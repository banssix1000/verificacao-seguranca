const express = require('express');
const path = require('path');
const crypto = require('crypto');

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const TURNSTILE_SECRET_KEY = process.env.TURNSTILE_SECRET_KEY;
const TELEGRAM_BOT_TOKEN = process.env.TELEGRAM_BOT_TOKEN;
const BOT_WEBHOOK_URL = process.env.BOT_WEBHOOK_URL; // Opcional: URL no seu bot para liberar o usuário
const WEBHOOK_SECRET = process.env.WEBHOOK_SECRET;   // Opcional: senha secreta entre os servidores

const CLOUDFLARE_TIMEOUT_MS = 10000;
const MAX_INIT_DATA_AGE_SECONDS = 600; // 10 minutos (igual ao prazo da mensagem do bot)

/**
 * Valida a assinatura HMAC-SHA256 oficial do Telegram Mini App
 * Impede que alguém falsifique o ID de outro usuário
 */
function verifyTelegramInitData(initData, botToken) {
  if (!initData || typeof initData !== 'string') {
    return { valid: false, reason: 'Dados do Telegram ausentes.' };
  }

  const params = new URLSearchParams(initData);
  const hash = params.get('hash');
  if (!hash) {
    return { valid: false, reason: 'Assinatura do Telegram ausente.' };
  }

  params.delete('hash');
  const dataCheckString = Array.from(params.entries())
    .sort((a, b) => a[0].localeCompare(b[0]))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n');

  const secretKey = crypto
    .createHmac('sha256', 'WebAppData')
    .update(botToken)
    .digest();

  const computedHash = crypto
    .createHmac('sha256', secretKey)
    .update(dataCheckString)
    .digest('hex');

  const hashBuf = Buffer.from(hash, 'hex');
  const computedBuf = Buffer.from(computedHash, 'hex');

  if (hashBuf.length !== computedBuf.length || !crypto.timingSafeEqual(hashBuf, computedBuf)) {
    return { valid: false, reason: 'Assinatura do Telegram inválida.' };
  }

  // Confere se não passou do prazo de 10 minutos
  const authDate = Number(params.get('auth_date'));
  const nowSec = Math.floor(Date.now() / 1000);
  if (!authDate || nowSec - authDate > MAX_INIT_DATA_AGE_SECONDS) {
    return { valid: false, reason: 'Prazo de verificação expirado. Clique em reiniciar no bot.' };
  }

  const userRaw = params.get('user');
  if (!userRaw) {
    return { valid: false, reason: 'Usuário do Telegram não encontrado.' };
  }

  const user = JSON.parse(userRaw);
  return { valid: true, user, startParam: params.get('start_param') || null };
}

/**
 * Envia mensagem direta de confirmação para o usuário no Telegram
 */
async function notifyTelegramUser(chatId) {
  if (!TELEGRAM_BOT_TOKEN || !chatId) return;

  await fetch(`https://api.telegram.org/bot${TELEGRAM_BOT_TOKEN}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text: '✅ *Verificação concluída com sucesso!*\n\nSua identidade foi confirmada e seu acesso foi liberado.',
      parse_mode: 'Markdown'
    })
  });
}

/**
 * Avisa o servidor do seu bot (se BOT_WEBHOOK_URL estiver configurada)
 */
async function notifyBotBackend(payload) {
  if (!BOT_WEBHOOK_URL) return;

  const controller = new AbortController();
  const timeout = setTimeout(() => controller.abort(), 8000);
  try {
    await fetch(BOT_WEBHOOK_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(WEBHOOK_SECRET ? { 'x-webhook-secret': WEBHOOK_SECRET } : {})
      },
      body: JSON.stringify(payload),
      signal: controller.signal
    });
  } catch (err) {
    console.error('[Webhook Bot Error]', err.message);
  } finally {
    clearTimeout(timeout);
  }
}

app.post('/api/verify-turnstile', async (req, res) => {
  const { token, initData } = req.body || {};

  if (!token || typeof token !== 'string') {
    return res.status(400).json({
      success: false,
      message: 'Token de verificação ausente ou inválido.'
    });
  }

  if (!TURNSTILE_SECRET_KEY) {
    return res.status(500).json({
      success: false,
      message: 'Chave secreta do Turnstile não configurada.'
    });
  }

  // Se TELEGRAM_BOT_TOKEN estiver configurado, valida obrigatoriamente o usuário do Mini App
  let telegramUser = null;
  let startParam = null;
  if (TELEGRAM_BOT_TOKEN && initData) {
    const check = verifyTelegramInitData(initData, TELEGRAM_BOT_TOKEN);
    if (!check.valid) {
      return res.status(403).json({
        success: false,
        message: check.reason
      });
    }
    telegramUser = check.user;
    startParam = check.startParam;
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), CLOUDFLARE_TIMEOUT_MS);

  try {
    const clientIp =
      req.headers['cf-connecting-ip'] ||
      (req.headers['x-forwarded-for'] && req.headers['x-forwarded-for'].split(',')[0].trim()) ||
      req.socket.remoteAddress;

    const formData = new URLSearchParams();
    formData.append('secret', TURNSTILE_SECRET_KEY);
    formData.append('response', token);
    if (clientIp) formData.append('remoteip', clientIp);

    const cfRes = await fetch('https://challenges.cloudflare.com/turnstile/v0/siteverify', {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: formData.toString(),
      signal: controller.signal
    });

    const outcome = await cfRes.json();

    if (!outcome.success) {
      return res.status(403).json({
        success: false,
        message: 'Verificação recusada pela Cloudflare. Tente novamente.',
        codes: outcome['error-codes'] || []
      });
    }

    // Dispara notificações em segundo plano sem travar a resposta do Mini App
    if (telegramUser && telegramUser.id) {
      await Promise.allSettled([
        notifyBotBackend({
          verified: true,
          userId: telegramUser.id,
          username: telegramUser.username || null,
          firstName: telegramUser.first_name || null,
          startParam,
          verifiedAt: new Date().toISOString()
        }),
        notifyTelegramUser(telegramUser.id)
      ]);
    }

    return res.status(200).json({
      success: true,
      message: 'Sessão autorizada! Retornando ao bot...'
    });
  } catch (err) {
    if (err.name === 'AbortError') {
      return res.status(504).json({
        success: false,
        message: 'Tempo limite excedido ao validar com a Cloudflare.'
      });
    }
    console.error('[Turnstile Error]', err);
    return res.status(500).json({
      success: false,
      message: 'Erro interno ao validar verificação de segurança.'
    });
  } finally {
    clearTimeout(timeoutId);
  }
});

app.get('/', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Servidor ativo na porta ${PORT}`);
});
