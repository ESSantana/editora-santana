// Login da Editora Santana — Google Identity Services + sessão própria.
//
// Como funciona (sem guardar senha de ninguém):
// 1. O navegador recebe do Google um ID token (JWT assinado pelo Google).
// 2. Este endpoint VERIFICA a assinatura do token com as chaves públicas do
//    Google (JWKS), o emissor, a audiência (GOOGLE_CLIENT_ID) e a validade.
// 3. Se estiver tudo certo, cria uma sessão da editora: cookie httpOnly,
//    Secure, SameSite=Lax, assinado com HMAC (SESSION_SECRET). O JavaScript
//    da página NÃO consegue ler esse cookie — é isso que fecha os buracos
//    do login antigo, que era só localStorage e aceitava qualquer senha.
//
// Variáveis de ambiente necessárias na Vercel (Production):
// - GOOGLE_CLIENT_ID: ID do cliente OAuth "Aplicativo da Web" criado no
//   Google Cloud Console (é público, pode aparecer no navegador).
// - SESSION_SECRET: texto longo e aleatório inventado pelo dono do site,
//   colado só na Vercel. Nunca vai para o código nem para o chat.

const crypto = require('crypto');

const COOKIE_NAME = 'editora_sessao';
const SESSION_DAYS = 7;
const GOOGLE_JWKS_URL = 'https://www.googleapis.com/oauth2/v3/certs';
const GOOGLE_ISSUERS = ['accounts.google.com', 'https://accounts.google.com'];

// Rate limit simples em memória (por instância): 30 req / 10 min por IP.
const buckets = new Map();
function rateLimited(ip) {
  const now = Date.now();
  const windowMs = 10 * 60 * 1000;
  const limit = 30;
  const arr = (buckets.get(ip) || []).filter((t) => now - t < windowMs);
  arr.push(now);
  buckets.set(ip, arr);
  if (buckets.size > 5000) buckets.clear();
  return arr.length > limit;
}

function b64urlToBuffer(s) {
  return Buffer.from(String(s).replace(/-/g, '+').replace(/_/g, '/'), 'base64');
}
function bufferToB64url(buf) {
  return Buffer.from(buf).toString('base64').replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
function parseJwt(token) {
  if (typeof token !== 'string' || token.length > 8192) return null;
  const parts = token.split('.');
  if (parts.length !== 3) return null;
  try {
    return {
      header: JSON.parse(b64urlToBuffer(parts[0]).toString('utf8')),
      payload: JSON.parse(b64urlToBuffer(parts[1]).toString('utf8')),
      signingInput: parts[0] + '.' + parts[1],
      signature: b64urlToBuffer(parts[2]),
    };
  } catch {
    return null;
  }
}

// Chaves públicas do Google, com cache respeitando o Cache-Control.
let jwksCache = { keys: null, expiresAt: 0 };
async function googleKeys() {
  if (jwksCache.keys && Date.now() < jwksCache.expiresAt) return jwksCache.keys;
  const r = await fetch(GOOGLE_JWKS_URL);
  if (!r.ok) throw new Error('jwks_unavailable');
  const data = await r.json();
  const cc = r.headers.get('cache-control') || '';
  const m = cc.match(/max-age=(\d+)/);
  const maxAge = m ? Math.min(parseInt(m[1], 10), 86400) : 3600;
  jwksCache = { keys: data.keys || [], expiresAt: Date.now() + maxAge * 1000 };
  return jwksCache.keys;
}

async function verifyGoogleIdToken(credential, clientId) {
  const jwt = parseJwt(credential);
  if (!jwt) return null;
  const { header, payload, signingInput, signature } = jwt;
  if (header.alg !== 'RS256' || !header.kid) return null;
  if (!GOOGLE_ISSUERS.includes(payload.iss)) return null;
  if (payload.aud !== clientId) return null;
  const now = Math.floor(Date.now() / 1000);
  if (!payload.exp || payload.exp < now) return null;
  if (payload.iat && payload.iat > now + 300) return null;
  if (!payload.sub || !payload.email || payload.email_verified !== true) return null;

  const keys = await googleKeys();
  const jwk = keys.find((k) => k.kid === header.kid && k.kty === 'RSA');
  if (!jwk) return null;
  const publicKey = crypto.createPublicKey({ key: jwk, format: 'jwk' });
  const ok = crypto.verify(
    'RSA-SHA256',
    Buffer.from(signingInput),
    publicKey,
    signature
  );
  if (!ok) return null;

  return {
    sub: String(payload.sub),
    nome: typeof payload.name === 'string' ? payload.name.slice(0, 120) : '',
    email: String(payload.email).slice(0, 200),
    foto: typeof payload.picture === 'string' && payload.picture.startsWith('https://')
      ? payload.picture.slice(0, 500)
      : '',
  };
}

function signSession(user, secret) {
  const now = Math.floor(Date.now() / 1000);
  const header = bufferToB64url(JSON.stringify({ alg: 'HS256', typ: 'JWT' }));
  const payload = bufferToB64url(JSON.stringify({
    sub: user.sub,
    nome: user.nome,
    email: user.email,
    foto: user.foto,
    iat: now,
    exp: now + SESSION_DAYS * 24 * 60 * 60,
  }));
  const input = header + '.' + payload;
  const sig = crypto.createHmac('sha256', secret).update(input).digest();
  return input + '.' + bufferToB64url(sig);
}

function verifySession(token, secret) {
  const jwt = parseJwt(token);
  if (!jwt || jwt.header.alg !== 'HS256') return null;
  const expected = crypto.createHmac('sha256', secret).update(jwt.signingInput).digest();
  if (expected.length !== jwt.signature.length) return null;
  if (!crypto.timingSafeEqual(expected, jwt.signature)) return null;
  const now = Math.floor(Date.now() / 1000);
  if (!jwt.payload.exp || jwt.payload.exp < now) return null;
  if (!jwt.payload.sub || !jwt.payload.email) return null;
  return {
    nome: jwt.payload.nome || '',
    email: jwt.payload.email,
    foto: jwt.payload.foto || '',
  };
}

function readCookie(req, name) {
  const raw = req.headers.cookie || '';
  for (const part of raw.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    if (part.slice(0, idx).trim() === name) {
      return decodeURIComponent(part.slice(idx + 1).trim());
    }
  }
  return null;
}

function sessionCookie(value, maxAgeSeconds) {
  return [
    COOKIE_NAME + '=' + encodeURIComponent(value),
    'Path=/',
    'HttpOnly',
    'Secure',
    'SameSite=Lax',
    'Max-Age=' + maxAgeSeconds,
  ].join('; ');
}

module.exports = async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');

  // Só o próprio site pode chamar (bloqueia abuso de outros domínios).
  const origin = req.headers.origin || '';
  const host = req.headers.host || '';
  if (origin) {
    try {
      if (new URL(origin).host !== host) {
        return res.status(403).json({ error: 'forbidden' });
      }
    } catch {
      return res.status(403).json({ error: 'forbidden' });
    }
  }

  const ip = String(req.headers['x-forwarded-for'] || req.socket?.remoteAddress || 'unknown')
    .split(',')[0]
    .trim();
  if (rateLimited(ip)) {
    return res.status(429).json({ error: 'rate_limited' });
  }

  const clientId = process.env.GOOGLE_CLIENT_ID || '';
  const secret = process.env.SESSION_SECRET || '';
  const configured = Boolean(clientId && secret && secret.length >= 32);

  if (req.method === 'GET') {
    // O front pergunta: login está ativado? Qual o Client ID (público)?
    // E já estou logado?
    let user = null;
    if (configured) {
      const token = readCookie(req, COOKIE_NAME);
      if (token) user = verifySession(token, secret);
    }
    return res.status(200).json({
      configured,
      clientId: configured ? clientId : null,
      user,
    });
  }

  if (req.method === 'POST') {
    if (!configured) {
      return res.status(503).json({ error: 'not_configured' });
    }
    let body = req.body;
    if (typeof body === 'string') {
      try { body = JSON.parse(body); } catch { body = null; }
    }
    const credential = body && typeof body.credential === 'string' ? body.credential : '';
    if (!credential) {
      return res.status(400).json({ error: 'missing_credential' });
    }
    let user = null;
    try {
      user = await verifyGoogleIdToken(credential, clientId);
    } catch {
      return res.status(502).json({ error: 'verify_unavailable' });
    }
    if (!user) {
      return res.status(401).json({ error: 'invalid_credential' });
    }
    const token = signSession(user, secret);
    res.setHeader('Set-Cookie', sessionCookie(token, SESSION_DAYS * 24 * 60 * 60));
    return res.status(200).json({
      user: { nome: user.nome, email: user.email, foto: user.foto },
    });
  }

  if (req.method === 'DELETE') {
    res.setHeader('Set-Cookie', sessionCookie('', 0));
    return res.status(200).json({ ok: true });
  }

  return res.status(405).json({ error: 'method_not_allowed' });
};
