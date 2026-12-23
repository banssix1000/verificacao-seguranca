import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

const TURNSTILE_SECRET_KEY = process.env.TURNSTILE_SECRET_KEY;
const CLOUDFLARE_TIMEOUT_MS = 10000;

app.post('/api/verify-turnstile', async (req, res) => {
  const { token } = req.body ?? {};

  if (!token || typeof token !== 'string') {
    return res.status(400).json({
      success: false,
      message: 'Token de verificação ausente ou inválido.'
    });
  }

  if (!TURNSTILE_SECRET_KEY) {
    return res.status(500).json({
      success: false,
      message: 'Chave secreta não configurada no servidor.'
    });
  }

  const controller = new AbortController();
  const timeoutId = setTimeout(() => controller.abort(), CLOUDFLARE_TIMEOUT_MS);

  try {
    const clientIp =
      req.headers['cf-connecting-ip'] ||
      req.headers['x-forwarded-for']?.split(',')[0]?.trim() ||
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

    return res.status(200).json({
      success: true,
      message: 'Sessão autorizada pelo servidor.'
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

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`Servidor ativo na porta ${PORT}`);
});
