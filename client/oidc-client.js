// OpenID Connect relying party (client app), shared by App A and App B.
//
// It's a confidential client using the backend-for-frontend pattern: the server holds all
// tokens and the browser only ever holds an HttpOnly session cookie. Tokens never reach
// JavaScript or localStorage.
import express from 'express';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import {
  TtlStore,
  createLogger,
  escapeHtml,
  formBody,
  parseCookies,
  randomToken,
  renderPage,
  requireSameOrigin,
  safeEqual,
  securityHeaders,
  sha256,
  sha256b64url,
  staticAssets,
  str,
} from '../shared/http.js';

const MINUTE = 60_000;
const LOGIN_TX_TTL = 10 * MINUTE;
const SESSION_TTL = 8 * 60 * MINUTE; // absolute lifetime of the app's own session
const SCOPE = 'openid profile email offline_access';
const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

class OidcError extends Error {
  constructor(code, message) {
    super(message ?? code);
    this.code = code;
  }
}

export function createClientApp({ id, name, tagline, baseUrl, issuer, clientId, clientSecret, cookiePrefix, accent, peer, secureCookies = false }) {
  const log = createLogger(id);
  const origin = new URL(baseUrl).origin;
  const redirectUri = `${baseUrl}/callback`;
  const SESSION_COOKIE = `${cookiePrefix}_session`;
  const TX_COOKIE = `${cookiePrefix}_auth_tx`;
  const cookieOptions = { httpOnly: true, secure: secureCookies, sameSite: 'lax', path: '/' };

  const sessions = new TtlStore(); // sha256(cookie) -> session
  const loginTransactions = new TtlStore(); // state -> { nonce, codeVerifier, returnTo }
  const seenLogoutTokens = new TtlStore(); // jti -> true (replay protection)

  // ---------------------------------------------------------------- provider metadata

  let providerPromise;
  function provider() {
    // Fetched lazily and cached; a failure is not cached, so the app recovers once the IdP is up.
    providerPromise ??= discover().catch((err) => {
      providerPromise = undefined;
      throw err;
    });
    return providerPromise;
  }

  async function discover() {
    const res = await fetch(`${issuer}/.well-known/openid-configuration`, { signal: AbortSignal.timeout(5000) });
    if (!res.ok) throw new Error(`OIDC discovery failed: HTTP ${res.status}`);
    const metadata = await res.json();
    // OIDC Discovery §4.3: the issuer in the document must be exactly the one we asked for.
    if (metadata.issuer !== issuer) throw new Error('OIDC discovery returned a different issuer');
    // The remote key set caches keys and refetches when it sees an unknown `kid`,
    // which is what makes IdP key rotation work without restarting clients.
    return { ...metadata, keys: createRemoteJWKSet(new URL(metadata.jwks_uri)) };
  }

  // ---------------------------------------------------------------- app

  const app = express();
  app.disable('x-powered-by');
  app.use(securityHeaders({ formAction: ["'self'", new URL(issuer).origin] }));
  app.use(staticAssets(accent));
  const sameOrigin = requireSameOrigin(origin);

  app.get('/', (req, res) => {
    const session = getSession(req);
    const body = session
      ? `<h1>Welcome back, ${escapeHtml(session.user.name ?? session.user.preferred_username)}</h1>
<p>You're signed in to ${escapeHtml(name)}.</p>
<div class="actions"><a class="button" href="/profile">View your session</a></div>`
      : `<h1>${escapeHtml(name)}</h1>
<p class="muted">You're not signed in.</p>
<div class="actions"><a class="button" href="/login?returnTo=%2Fprofile">Sign in with SSO</a></div>`;
    res.type('html').send(page(name, body));
  });

  // Step 1: send the browser to the IdP.
  app.get('/login', async (req, res) => {
    const p = await provider();
    const state = randomToken(); // CSRF protection for the callback
    const nonce = randomToken(); // binds the ID token to this login (replay protection)
    const codeVerifier = randomToken(32); // PKCE: 43 chars, kept server-side
    loginTransactions.set(state, { nonce, codeVerifier, returnTo: safeReturnTo(str(req.query.returnTo)) }, LOGIN_TX_TTL);
    // Bind the transaction to this browser. SameSite=Lax still sends the cookie on the IdP's
    // top-level GET redirect back to us. (With response_mode=form_post it would not.)
    res.cookie(TX_COOKIE, state, { ...cookieOptions, path: '/callback', maxAge: LOGIN_TX_TTL });

    const url = new URL(p.authorization_endpoint);
    url.search = new URLSearchParams({
      response_type: 'code',
      client_id: clientId,
      redirect_uri: redirectUri,
      scope: SCOPE,
      state,
      nonce,
      code_challenge: sha256b64url(codeVerifier),
      code_challenge_method: 'S256',
      ...(req.query.prompt === 'login' ? { prompt: 'login' } : {}),
    }).toString();
    res.redirect(303, url.href);
  });

  // Step 2: the IdP redirects back here with a code.
  app.get('/callback', async (req, res) => {
    const expectedState = parseCookies(req.headers.cookie)[TX_COOKIE];
    res.clearCookie(TX_COOKIE, { ...cookieOptions, path: '/callback' });

    const state = str(req.query.state);
    if (!state || !expectedState || !safeEqual(state, expectedState)) {
      return failLogin(res, 'State mismatch: this sign-in was not started from this browser.');
    }
    const tx = loginTransactions.get(state);
    loginTransactions.delete(state); // one-time use
    if (!tx) return failLogin(res, 'This sign-in attempt has expired. Please try again.');

    const p = await provider();
    // RFC 9207: the response must come from the IdP we sent the user to (mix-up attack defence).
    if (str(req.query.iss) !== p.issuer) return failLogin(res, 'Unexpected issuer in the authorization response.');
    if (req.query.error) return failLogin(res, `The identity provider returned an error: ${str(req.query.error_description) ?? str(req.query.error)}`);
    const code = str(req.query.code);
    if (!code) return failLogin(res, 'Missing authorization code.');

    try {
      const tokens = await tokenRequest(p, { grant_type: 'authorization_code', code, redirect_uri: redirectUri, code_verifier: tx.codeVerifier });

      // Validate the ID token: signature (key from JWKS, alg allow-list so 'none' and HS256 key
      // confusion are impossible), issuer, audience, expiry, age, then nonce.
      const { payload: claims } = await jwtVerify(tokens.id_token, p.keys, {
        issuer: p.issuer,
        audience: clientId,
        algorithms: ['RS256'],
        maxTokenAge: '10m',
        clockTolerance: 30,
      });
      if (typeof claims.nonce !== 'string' || !safeEqual(claims.nonce, tx.nonce)) throw new OidcError('invalid_nonce', 'Nonce mismatch');
      if (Array.isArray(claims.aud) && claims.aud.length > 1 && claims.azp !== clientId) throw new OidcError('invalid_azp', 'azp mismatch');

      const user = await fetchUserinfo(p, tokens.access_token);
      // OIDC Core §5.3.2: userinfo `sub` must match the ID token, otherwise it may be substituted.
      if (user.sub !== claims.sub) throw new OidcError('sub_mismatch', 'userinfo sub does not match ID token');

      // Session fixation defence: new session id on every login, any previous one discarded.
      destroySession(req, res);
      const raw = randomToken();
      sessions.set(
        sha256(raw),
        {
          sub: claims.sub,
          sid: claims.sid,
          idToken: tokens.id_token,
          idClaims: claims,
          user,
          accessToken: tokens.access_token,
          accessTokenExpiresAt: Date.now() + tokens.expires_in * 1000,
          refreshToken: tokens.refresh_token,
          refreshCount: 0,
          createdAt: Date.now(),
        },
        SESSION_TTL,
      );
      res.cookie(SESSION_COOKIE, raw, { ...cookieOptions, maxAge: SESSION_TTL });
      log(`signed in ${user.preferred_username} (IdP session ${claims.sid})`);
      res.redirect(303, tx.returnTo);
    } catch (err) {
      log(`sign-in failed: ${err.code ?? err.name}: ${err.message}`);
      failLogin(res, 'Sign-in failed. Please try again.');
    }
  });

  app.get('/profile', requireLogin, async (req, res) => {
    const session = req.oidcSession;
    let live;
    try {
      // Calls the IdP with the access token, refreshing it first if it's about to expire.
      live = await fetchUserinfo(await provider(), await getAccessToken(session));
    } catch (err) {
      log(`session no longer valid (${err.code ?? err.message}); signing in again`);
      destroySession(req, res);
      return res.redirect(303, `/login?returnTo=${encodeURIComponent('/profile')}`);
    }
    res.type('html').send(page(`${name} · Session`, profileBody(session, live)));
  });

  app.post('/refresh', formBody, sameOrigin, requireLogin, async (req, res) => {
    try {
      await getAccessToken(req.oidcSession, { force: true });
      res.redirect(303, '/profile');
    } catch (err) {
      log(`refresh failed: ${err.code ?? err.message}`);
      destroySession(req, res);
      res.redirect(303, '/login?returnTo=%2Fprofile');
    }
  });

  // RP-initiated logout: end the local session, then send the browser to the IdP to end the
  // SSO session. The IdP then notifies every other app via back-channel logout.
  app.post('/logout', formBody, sameOrigin, async (req, res) => {
    const session = getSession(req);
    destroySession(req, res);
    const p = await provider();
    const url = new URL(p.end_session_endpoint);
    url.search = new URLSearchParams({
      client_id: clientId,
      post_logout_redirect_uri: `${baseUrl}/`,
      ...(session ? { id_token_hint: session.idToken } : {}),
    }).toString();
    res.redirect(303, url.href);
  });

  // Back-channel logout (server-to-server, no browser and no cookies involved). The logout
  // token's signature is what authenticates the request, so this route needs no CSRF check.
  app.post('/backchannel-logout', formBody, async (req, res) => {
    res.set('Cache-Control', 'no-store');
    try {
      const token = str(req.body.logout_token);
      if (!token) throw new Error('missing logout_token');
      const p = await provider();
      const { payload } = await jwtVerify(token, p.keys, {
        issuer: p.issuer,
        audience: clientId,
        algorithms: ['RS256'],
        typ: 'logout+jwt',
        maxTokenAge: '2m',
        requiredClaims: ['iat', 'jti'],
      });
      if (typeof payload.events?.[BACKCHANNEL_LOGOUT_EVENT] !== 'object') throw new Error('not a logout event');
      if ('nonce' in payload) throw new Error('logout token must not contain a nonce');
      if (!payload.sid && !payload.sub) throw new Error('logout token needs sid or sub');
      if (seenLogoutTokens.get(payload.jti)) throw new Error('replayed logout token');
      seenLogoutTokens.set(payload.jti, true, 5 * MINUTE);

      let ended = 0;
      for (const [key, s] of sessions.entries()) {
        if (payload.sid ? s.sid === payload.sid : s.sub === payload.sub) {
          sessions.delete(key);
          ended += 1;
        }
      }
      log(`back-channel logout: ended ${ended} local session(s) for IdP session ${payload.sid}`);
      res.status(200).end();
    } catch (err) {
      log(`back-channel logout rejected: ${err.message}`);
      res.status(400).json({ error: 'invalid_request' });
    }
  });

  app.use((err, req, res, next) => {
    log(`error: ${err.stack ?? err}`);
    if (res.headersSent) return next(err);
    res.status(500).type('html').send(page('Error', '<h1>Something went wrong</h1><p class="muted">Please try again.</p>'));
  });

  // ---------------------------------------------------------------- tokens

  async function tokenRequest(p, params) {
    // client_secret_basic. Per RFC 6749 §2.3.1 the id and secret are form-encoded before base64.
    const credentials = Buffer.from(`${encodeURIComponent(clientId)}:${encodeURIComponent(clientSecret)}`).toString('base64');
    const res = await fetch(p.token_endpoint, {
      method: 'POST',
      headers: { Authorization: `Basic ${credentials}`, 'Content-Type': 'application/x-www-form-urlencoded', Accept: 'application/json' },
      body: new URLSearchParams(params),
      signal: AbortSignal.timeout(5000),
    });
    const body = await res.json().catch(() => ({}));
    if (!res.ok) throw new OidcError(body.error ?? 'token_error', body.error_description ?? `HTTP ${res.status}`);
    if (String(body.token_type).toLowerCase() !== 'bearer') throw new OidcError('invalid_token_type');
    return body;
  }

  async function fetchUserinfo(p, accessToken) {
    const res = await fetch(p.userinfo_endpoint, {
      headers: { Authorization: `Bearer ${accessToken}`, Accept: 'application/json' },
      signal: AbortSignal.timeout(5000),
    });
    if (!res.ok) throw new OidcError('userinfo_failed', `HTTP ${res.status}`);
    return res.json();
  }

  async function getAccessToken(session, { force = false } = {}) {
    if (!force && session.accessTokenExpiresAt - Date.now() > 30_000) return session.accessToken;
    if (!session.refreshToken) throw new OidcError('login_required', 'access token expired and there is no refresh token');
    // Single-flight: parallel requests share one refresh. Two concurrent refreshes would send the
    // same refresh token twice, and the IdP's reuse detection would revoke the whole grant.
    session.refreshing ??= refreshSession(session).finally(() => {
      session.refreshing = undefined;
    });
    await session.refreshing;
    return session.accessToken;
  }

  async function refreshSession(session) {
    const tokens = await tokenRequest(await provider(), { grant_type: 'refresh_token', refresh_token: session.refreshToken });
    session.accessToken = tokens.access_token;
    session.accessTokenExpiresAt = Date.now() + tokens.expires_in * 1000;
    session.refreshToken = tokens.refresh_token ?? session.refreshToken; // rotated
    session.refreshCount += 1;
    log(`refreshed tokens for ${session.user.preferred_username} (rotation #${session.refreshCount})`);
  }

  // ---------------------------------------------------------------- sessions

  function getSession(req) {
    const raw = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    return raw ? sessions.get(sha256(raw)) : undefined;
  }

  function destroySession(req, res) {
    const raw = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    if (raw) sessions.delete(sha256(raw));
    res.clearCookie(SESSION_COOKIE, cookieOptions);
  }

  function requireLogin(req, res, next) {
    const session = getSession(req);
    if (!session) return res.redirect(303, `/login?returnTo=${encodeURIComponent(req.originalUrl)}`);
    req.oidcSession = session;
    next();
  }

  // ---------------------------------------------------------------- views

  function page(title, body) {
    return renderPage({ title, brand: `${escapeHtml(name)} <small>${escapeHtml(tagline)}</small>`, body });
  }

  function failLogin(res, message) {
    res
      .status(400)
      .type('html')
      .send(page('Sign-in failed', `<h1>Sign-in failed</h1><div class="error" role="alert">${escapeHtml(message)}</div><a class="button" href="/">Back to start</a>`));
  }

  function profileBody(session, live) {
    const c = session.idClaims;
    const when = (seconds) => new Date(seconds * 1000).toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    const rows = (pairs) => pairs.map(([k, v]) => `<tr><th>${escapeHtml(k)}</th><td>${escapeHtml(v)}</td></tr>`).join('');
    const expiresIn = Math.max(0, Math.round((session.accessTokenExpiresAt - Date.now()) / 1000));
    return `<h1>Hello, ${escapeHtml(live.name ?? live.preferred_username)}</h1>
<p class="muted">Signed in to ${escapeHtml(name)} through the identity provider.</p>
<div class="actions">
  <a class="button" href="${escapeHtml(peer.url)}/profile">Open ${escapeHtml(peer.name)} (no password needed)</a>
  <form method="post" action="/refresh"><button class="secondary" type="submit">Rotate tokens</button></form>
  <form method="post" action="/logout"><button class="secondary" type="submit">Sign out everywhere</button></form>
</div>

<h2>User (from /userinfo)</h2>
<table>${rows(Object.entries(live).map(([k, v]) => [k, String(v)]))}</table>

<h2>ID token claims (verified)</h2>
<table>${rows([
      ['iss', c.iss],
      ['sub', c.sub],
      ['aud', c.aud],
      ['sid (IdP session)', c.sid],
      ['auth_time', when(c.auth_time)],
      ['iat', when(c.iat)],
      ['exp', when(c.exp)],
    ])}</table>

<h2>Tokens (held on the server, never sent to the browser)</h2>
<table>${rows([
      ['access token expires in', `${expiresIn}s`],
      ['refresh token', session.refreshToken ? 'present, rotated on every use' : 'none'],
      ['refreshes so far', String(session.refreshCount)],
    ])}</table>`;
  }

  return app;
}

/** Only allow local paths as post-login destinations; '//evil.com' and '/\\evil.com' are open redirects. */
function safeReturnTo(value) {
  if (!value || !value.startsWith('/') || value.startsWith('//') || value.startsWith('/\\')) return '/';
  return value;
}
