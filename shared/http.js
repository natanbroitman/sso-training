// Small helpers shared by the IdP and the client apps.
import crypto from 'node:crypto';
import fs from 'node:fs';
import express from 'express';

/** 256 bits of CSPRNG output, base64url. Used for every secret: codes, tokens, session ids, state, nonce. */
export const randomToken = (bytes = 32) => crypto.randomBytes(bytes).toString('base64url');

/** Store hashes of bearer secrets, never the secrets: a leaked store then leaks nothing usable. */
export const sha256 = (value) => crypto.createHash('sha256').update(value).digest('hex');
export const sha256b64url = (value) => crypto.createHash('sha256').update(value).digest('base64url');

/** Constant-time string comparison (hashing first removes the length leak and the length-mismatch throw). */
export function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  return crypto.timingSafeEqual(Buffer.from(sha256(a), 'hex'), Buffer.from(sha256(b), 'hex'));
}

/** Only accept single string parameters. Repeated parameters (arrays) are treated as missing. */
export const str = (value) => (typeof value === 'string' ? value : undefined);

export function parseCookies(header = '') {
  const cookies = {};
  for (const part of header.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    const name = part.slice(0, i).trim();
    if (!name || name in cookies) continue;
    try {
      cookies[name] = decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      /* ignore malformed cookie */
    }
  }
  return cookies;
}

export function escapeHtml(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

/** In-memory key/value store with per-entry expiry. Production: Redis or a database with TTL indexes. */
export class TtlStore {
  #map = new Map();

  constructor(sweepEveryMs = 60_000) {
    setInterval(() => this.sweep(), sweepEveryMs).unref();
  }

  set(key, value, ttlMs) {
    this.#map.set(key, { value, expiresAt: Date.now() + ttlMs });
    return value;
  }

  get(key) {
    const entry = this.#map.get(key);
    if (!entry) return undefined;
    if (entry.expiresAt <= Date.now()) {
      this.#map.delete(key);
      return undefined;
    }
    return entry.value;
  }

  delete(key) {
    return this.#map.delete(key);
  }

  *entries() {
    const now = Date.now();
    for (const [key, entry] of this.#map) if (entry.expiresAt > now) yield [key, entry.value];
  }

  sweep() {
    const now = Date.now();
    for (const [key, entry] of this.#map) if (entry.expiresAt <= now) this.#map.delete(key);
  }
}

/** Defensive headers on every response. */
export function securityHeaders({ formAction = ["'self'"] } = {}) {
  const csp = [
    "default-src 'none'",
    "style-src 'self'",
    "img-src 'self'",
    // Chrome applies form-action to the redirect after a form POST, so the
    // targets of those redirects (other apps, the IdP) have to be listed.
    `form-action ${formAction.join(' ')}`,
    "frame-ancestors 'none'", // clickjacking: nobody may frame the login page
    "base-uri 'none'",
  ].join('; ');
  return (req, res, next) => {
    res.set({
      'Content-Security-Policy': csp,
      'X-Frame-Options': 'DENY',
      'X-Content-Type-Options': 'nosniff',
      // 'same-origin' keeps codes and state in URLs from leaking to other sites via Referer,
      // and (unlike 'no-referrer') still lets same-origin POSTs carry a real Origin header.
      'Referrer-Policy': 'same-origin',
      'Cache-Control': 'no-store',
      'Cross-Origin-Opener-Policy': 'same-origin',
    });
    next();
  };
}

/**
 * CSRF defence for state-changing endpoints, on top of SameSite=Lax cookies:
 * a browser always sends Origin on a POST, so a cross-site form post is rejected.
 */
export function requireSameOrigin(allowedOrigin) {
  return (req, res, next) => {
    const origin = req.headers.origin;
    const site = req.headers['sec-fetch-site'];
    const ok = origin ? origin === allowedOrigin : !site || site === 'same-origin' || site === 'none';
    if (ok) return next();
    res.status(403).type('text/plain').send('Cross-origin request blocked.');
  };
}

/** urlencoded body parser with a size cap; guarantees req.body is an object. */
export const formBody = [
  express.urlencoded({ extended: false, limit: '10kb' }),
  (req, res, next) => {
    req.body ??= {};
    next();
  },
];

const styleCss = fs.readFileSync(new URL('./style.css', import.meta.url), 'utf8');

export function staticAssets(accent) {
  const router = express.Router();
  router.get('/style.css', (req, res) => res.type('text/css').set('Cache-Control', 'public, max-age=300').send(styleCss));
  router.get('/theme.css', (req, res) => res.type('text/css').set('Cache-Control', 'public, max-age=300').send(`:root { --accent: ${accent}; }`));
  return router;
}

/** Everything interpolated into `body` must already be escaped by the caller. */
export function renderPage({ title, brand, body, narrow = false }) {
  return `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>${escapeHtml(title)}</title>
<link rel="stylesheet" href="/style.css">
<link rel="stylesheet" href="/theme.css">
</head>
<body>
<header class="topbar"><span class="brand">${brand}</span></header>
<main class="card${narrow ? ' narrow' : ''}">
${body}
</main>
</body>
</html>`;
}

export function createLogger(name) {
  return (message) => {
    if (process.env.SSO_LOG === 'off') return;
    console.log(`${new Date().toISOString().slice(11, 19)}  ${name.padEnd(6)} ${message}`);
  };
}
