// OpenID Connect identity provider (authorization server).
//
// Implements: Authorization Code flow + PKCE (S256 only), discovery, JWKS,
// RS256-signed ID tokens, userinfo, refresh token rotation with reuse detection,
// RP-initiated logout and back-channel logout.
import crypto from 'node:crypto';
import express from 'express';
import { SignJWT, calculateJwkThumbprint, compactVerify, createLocalJWKSet, exportJWK, generateKeyPair } from 'jose';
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
import { createUserStore } from './store.js';

const MINUTE = 60_000;
const TTL = {
  authCode: 1 * MINUTE, // short-lived and single use
  loginRequest: 10 * MINUTE,
  ssoSession: 8 * 60 * MINUTE,
  accessToken: 5 * MINUTE, // short, so a leaked token is useful only briefly
  refreshToken: 7 * 24 * 60 * MINUTE,
  loginThrottle: 15 * MINUTE,
};
const ID_TOKEN_LIFETIME = '5m';
const MAX_FAILED_LOGINS = 5;
const SUPPORTED_SCOPES = ['openid', 'profile', 'email', 'offline_access'];
const BACKCHANNEL_LOGOUT_EVENT = 'http://schemas.openid.net/event/backchannel-logout';

const SESSION_COOKIE = 'idp_session'; // production: '__Host-idp_session' (requires Secure, Path=/, no Domain)
const BINDING_COOKIE = 'idp_login_binding';

const nowSeconds = () => Math.floor(Date.now() / 1000);

export async function createIdp({ issuer, clients: registrations, accent = '#7c3aed', users = createUserStore(), secureCookies = false }) {
  const log = createLogger('idp');
  const issuerOrigin = new URL(issuer).origin;

  // Client registry. Client secrets are high-entropy random strings, so a fast hash is
  // enough (unlike passwords). Better still in production: private_key_jwt or mTLS.
  const clients = new Map(
    registrations.map(({ client_secret, ...c }) => [c.client_id, { ...c, secretHash: sha256(client_secret) }]),
  );

  // Signing key. Generated at startup here; production keeps it in a KMS/HSM and rotates it,
  // publishing old + new keys in the JWKS during the overlap (clients select by `kid`).
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const publicJwk = await exportJWK(publicKey);
  const kid = await calculateJwkThumbprint(publicJwk);
  const jwks = { keys: [{ ...publicJwk, kid, alg: 'RS256', use: 'sig' }] };
  const ownKeySet = createLocalJWKSet(jwks);

  // All secrets are stored by hash: sha256(code / token / cookie) -> record.
  const sessions = new TtlStore(); // SSO sessions: { sid, sub, username, authTime, clients:Set }
  const loginRequests = new TtlStore(); // pending /authorize requests waiting for the login form
  const codes = new TtlStore();
  const accessTokens = new TtlStore();
  const refreshTokens = new TtlStore();
  const grantsBySid = new TtlStore(); // sid -> Set(grantId), so logout can revoke the session's tokens
  const revokedGrants = new TtlStore();
  const failedLogins = new TtlStore();

  const cookieOptions = { httpOnly: true, secure: secureCookies, sameSite: 'lax', path: '/' };

  const discovery = {
    issuer,
    authorization_endpoint: `${issuer}/authorize`,
    token_endpoint: `${issuer}/token`,
    userinfo_endpoint: `${issuer}/userinfo`,
    jwks_uri: `${issuer}/jwks`,
    end_session_endpoint: `${issuer}/logout`,
    scopes_supported: SUPPORTED_SCOPES,
    response_types_supported: ['code'],
    response_modes_supported: ['query'],
    grant_types_supported: ['authorization_code', 'refresh_token'],
    subject_types_supported: ['public'],
    id_token_signing_alg_values_supported: ['RS256'],
    token_endpoint_auth_methods_supported: ['client_secret_basic'],
    code_challenge_methods_supported: ['S256'],
    claims_supported: ['sub', 'iss', 'aud', 'exp', 'iat', 'auth_time', 'nonce', 'sid', 'name', 'preferred_username', 'email', 'email_verified'],
    authorization_response_iss_parameter_supported: true,
    backchannel_logout_supported: true,
    backchannel_logout_session_supported: true,
  };

  const app = express();
  app.disable('x-powered-by');
  const clientOrigins = [...new Set(registrations.flatMap((c) => [...c.redirect_uris, ...c.post_logout_redirect_uris]).map((u) => new URL(u).origin))];
  app.use(securityHeaders({ formAction: ["'self'", ...clientOrigins] }));
  app.use(staticAssets(accent));
  const sameOrigin = requireSameOrigin(issuerOrigin);

  // ---------------------------------------------------------------- metadata

  app.get('/.well-known/openid-configuration', (req, res) => {
    res.set('Cache-Control', 'public, max-age=3600').json(discovery);
  });

  app.get('/jwks', (req, res) => {
    res.set('Cache-Control', 'public, max-age=600').json(jwks);
  });

  // ---------------------------------------------------------------- authorization endpoint

  app.get('/authorize', (req, res) => {
    const q = req.query;

    // 1. Validate client_id and redirect_uri BEFORE anything else. If either is wrong we show an
    //    error page and never redirect: redirecting to an unvalidated URI would make us an open
    //    redirector and could send codes to an attacker. Matching is exact string comparison.
    const client = clients.get(str(q.client_id));
    if (!client) return errorPage(res, 400, 'Unknown client_id.');
    const redirectUri = str(q.redirect_uri);
    if (!redirectUri || !client.redirect_uris.includes(redirectUri)) {
      return errorPage(res, 400, 'redirect_uri does not exactly match a URI registered for this client.');
    }

    // 2. From here on errors go back to the (now trusted) redirect_uri.
    const state = str(q.state);
    const fail = (error, description) => {
      log(`authorize: rejected request from ${client.client_id}: ${error}`);
      redirectTo(res, redirectUri, { error, error_description: description, state, iss: issuer });
    };
    if (str(q.response_type) !== 'code') return fail('unsupported_response_type', 'Only response_type=code is supported.');
    const scopes = (str(q.scope) ?? '').split(' ').filter(Boolean);
    if (!scopes.includes('openid')) return fail('invalid_scope', 'scope must include openid.');
    if (!state) return fail('invalid_request', 'state is required.');
    const nonce = str(q.nonce);
    if (!nonce) return fail('invalid_request', 'nonce is required.');
    const codeChallenge = str(q.code_challenge);
    if (str(q.code_challenge_method) !== 'S256' || !codeChallenge || !/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) {
      return fail('invalid_request', 'PKCE is required, with code_challenge_method=S256.');
    }

    const request = {
      clientId: client.client_id,
      redirectUri,
      scope: scopes.filter((s) => SUPPORTED_SCOPES.includes(s)).join(' '),
      state,
      nonce,
      codeChallenge,
    };
    const prompt = new Set((str(q.prompt) ?? '').split(' ').filter(Boolean));
    const session = getSession(req);

    // 3. This is the "single" in single sign-on: an existing IdP session means no password prompt.
    if (session && !prompt.has('login')) {
      log(`authorize: ${session.username} already has an SSO session -> code for ${client.client_id}, no prompt`);
      return issueCode(res, session, request);
    }
    if (prompt.has('none')) return fail('login_required', 'The user is not signed in.');

    showLoginForm(req, res, request, client);
  });

  function showLoginForm(req, res, request, client, { status = 200, error, username = '', loginId = randomToken() } = {}) {
    // Login CSRF defence: the pending request is bound to this browser via a cookie. An attacker
    // can start their own /authorize, but can't make the victim's browser present this cookie
    // value, so they can't log the victim into the attacker's account.
    let binding = parseCookies(req.headers.cookie)[BINDING_COOKIE];
    if (!binding) {
      binding = randomToken();
      res.cookie(BINDING_COOKIE, binding, { ...cookieOptions, maxAge: TTL.loginRequest });
    }
    loginRequests.set(loginId, { request, binding }, TTL.loginRequest);

    res.status(status).type('html').send(
      page(
        'Sign in',
        `<h1>Sign in</h1>
<p class="muted">to continue to <strong>${escapeHtml(client.name)}</strong></p>
${error ? `<div class="error" role="alert">${escapeHtml(error)}</div>` : ''}
<form method="post" action="/login">
  <input type="hidden" name="login_id" value="${escapeHtml(loginId)}">
  <label for="username">Username</label>
  <input id="username" name="username" type="text" autocomplete="username" autocapitalize="none" value="${escapeHtml(username)}" required autofocus>
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>`,
        true,
      ),
    );
  }

  app.post('/login', formBody, sameOrigin, (req, res) => {
    const loginId = str(req.body.login_id);
    const pending = loginId && loginRequests.get(loginId);
    const binding = parseCookies(req.headers.cookie)[BINDING_COOKIE];
    if (!pending || !binding || !safeEqual(pending.binding, binding)) {
      return errorPage(res, 400, 'This sign-in request has expired or is invalid. Go back to the application and try again.');
    }
    const client = clients.get(pending.request.clientId);
    const username = (str(req.body.username) ?? '').trim().toLowerCase();
    const password = str(req.body.password) ?? '';

    // Online brute-force defence: throttle per (IP, username). Keying on IP as well stops an
    // attacker from locking a victim out from elsewhere. Production also adds per-IP limits,
    // breached-password checks and MFA.
    const throttleKey = `${req.ip}|${username}`;
    const failures = failedLogins.get(throttleKey) ?? 0;
    if (failures >= MAX_FAILED_LOGINS) {
      log(`login: throttled ${username || '(blank)'} from ${req.ip}`);
      return showLoginForm(req, res, pending.request, client, { status: 429, loginId, username, error: 'Too many failed attempts. Try again in 15 minutes.' });
    }

    const user = users.authenticate(username, password);
    if (!user) {
      failedLogins.set(throttleKey, failures + 1, TTL.loginThrottle);
      // Same message for unknown user and wrong password: no username enumeration.
      return showLoginForm(req, res, pending.request, client, { status: 401, loginId, username, error: 'Invalid username or password.' });
    }

    failedLogins.delete(throttleKey);
    loginRequests.delete(loginId);
    const session = startSession(req, res, user);
    log(`login: ${user.username} signed in, SSO session ${session.sid}`);
    issueCode(res, session, pending.request);
  });

  function issueCode(res, session, request) {
    const code = randomToken();
    codes.set(sha256(code), { ...request, sub: session.sub, sid: session.sid, authTime: session.authTime, used: false }, TTL.authCode);
    session.clients.add(request.clientId); // remember who to notify at logout
    // `iss` in the response (RFC 9207) lets clients detect IdP mix-up attacks.
    redirectTo(res, request.redirectUri, { code, state: request.state, iss: issuer });
  }

  // ---------------------------------------------------------------- token endpoint

  app.post('/token', formBody, async (req, res) => {
    res.set({ 'Cache-Control': 'no-store', Pragma: 'no-cache' });
    const client = authenticateClient(req);
    if (!client) {
      return res.status(401).set('WWW-Authenticate', 'Basic realm="token"').json({ error: 'invalid_client' });
    }
    const grantType = str(req.body.grant_type);
    if (grantType === 'authorization_code') return authorizationCodeGrant(req, res, client);
    if (grantType === 'refresh_token') return refreshTokenGrant(req, res, client);
    return oauthError(res, 'unsupported_grant_type', 'Supported: authorization_code, refresh_token.');
  });

  function authenticateClient(req) {
    const match = /^Basic ([A-Za-z0-9+/=]+)$/i.exec(req.headers.authorization ?? '');
    if (!match) return null;
    const decoded = Buffer.from(match[1], 'base64').toString('utf8');
    const i = decoded.indexOf(':');
    if (i < 0) return null;
    let clientId;
    let secret;
    try {
      // RFC 6749 §2.3.1: both parts are form-urlencoded before base64.
      clientId = decodeURIComponent(decoded.slice(0, i));
      secret = decodeURIComponent(decoded.slice(i + 1));
    } catch {
      return null;
    }
    const client = clients.get(clientId);
    const secretOk = safeEqual(sha256(secret), client?.secretHash ?? sha256(crypto.randomUUID()));
    if (!client || !secretOk) return null;
    if (req.body.client_id !== undefined && req.body.client_id !== clientId) return null;
    return client;
  }

  async function authorizationCodeGrant(req, res, client) {
    const code = str(req.body.code);
    const record = code && codes.get(sha256(code));
    if (!record) return oauthError(res, 'invalid_grant', 'Invalid or expired authorization code.');

    if (record.used) {
      // A code presented twice has leaked. Revoke whatever was issued from it (RFC 9700 §4.2.1).
      if (record.grantId) revokeGrant(record.grantId);
      log(`SECURITY: authorization code replayed by ${client.client_id}; tokens from that code revoked`);
      return oauthError(res, 'invalid_grant', 'Authorization code has already been used.');
    }
    // Burn the code before any other check: a failed attempt still consumes it.
    // (Node runs this synchronously, so two parallel requests can't both get past this line.)
    record.used = true;

    if (record.clientId !== client.client_id) return oauthError(res, 'invalid_grant', 'Code was issued to a different client.');
    if (str(req.body.redirect_uri) !== record.redirectUri) return oauthError(res, 'invalid_grant', 'redirect_uri does not match the authorization request.');

    // PKCE: only whoever created the code_challenge knows the verifier. Stops a stolen code being redeemed.
    const verifier = str(req.body.code_verifier);
    if (!verifier || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier) || !safeEqual(sha256b64url(verifier), record.codeChallenge)) {
      return oauthError(res, 'invalid_grant', 'PKCE verification failed.');
    }

    record.grantId = randomToken(16);
    trackGrant(record.sid, record.grantId);
    const tokens = mintTokens({ client, ...record });
    tokens.id_token = await signIdToken({ client, ...record });
    log(`token: issued tokens to ${client.client_id} for session ${record.sid}`);
    res.json(tokens);
  }

  function refreshTokenGrant(req, res, client) {
    const token = str(req.body.refresh_token);
    const record = token && refreshTokens.get(sha256(token));
    if (!record || revokedGrants.get(record.grantId)) return oauthError(res, 'invalid_grant', 'Invalid or revoked refresh token.');
    if (record.clientId !== client.client_id) return oauthError(res, 'invalid_grant', 'Refresh token was issued to a different client.');

    if (record.used) {
      // Rotation + reuse detection: each refresh token works once. If an old one comes back,
      // either the attacker or the real client is using a stolen copy; we can't tell which,
      // so the whole grant is revoked and the user must sign in again.
      revokeGrant(record.grantId);
      log(`SECURITY: refresh token reuse by ${client.client_id}; grant revoked`);
      return oauthError(res, 'invalid_grant', 'Refresh token reuse detected; the grant has been revoked.');
    }
    record.used = true;

    log(`token: rotated refresh token for ${client.client_id}`);
    res.json(mintTokens({ client, ...record }));
  }

  function mintTokens({ client, sub, sid, scope, grantId, authTime }) {
    // Opaque access tokens: the IdP looks them up, so they can be revoked at once.
    // (JWT access tokens, RFC 9068, avoid the lookup but can't be revoked before they expire.)
    const accessToken = randomToken();
    accessTokens.set(sha256(accessToken), { sub, scope, grantId, clientId: client.client_id }, TTL.accessToken);
    const response = { access_token: accessToken, token_type: 'Bearer', expires_in: TTL.accessToken / 1000, scope };

    if (scope.split(' ').includes('offline_access')) {
      const refreshToken = randomToken();
      refreshTokens.set(sha256(refreshToken), { sub, sid, scope, grantId, authTime, clientId: client.client_id, used: false }, TTL.refreshToken);
      response.refresh_token = refreshToken;
    }
    return response;
  }

  function signIdToken({ client, sub, sid, nonce, authTime }) {
    // The ID token proves *authentication* to the client. It's meant for the client to read, and is
    // never used to call APIs (that's the access token's job). Profile claims come from /userinfo.
    return new SignJWT({ nonce, sid, auth_time: authTime })
      .setProtectedHeader({ alg: 'RS256', kid, typ: 'JWT' })
      .setIssuer(issuer)
      .setSubject(sub)
      .setAudience(client.client_id)
      .setIssuedAt()
      .setExpirationTime(ID_TOKEN_LIFETIME)
      .sign(privateKey);
  }

  function trackGrant(sid, grantId) {
    const grants = grantsBySid.get(sid) ?? new Set();
    grants.add(grantId);
    grantsBySid.set(sid, grants, TTL.refreshToken);
  }

  function revokeGrant(grantId) {
    revokedGrants.set(grantId, true, TTL.refreshToken);
  }

  // ---------------------------------------------------------------- userinfo

  app.get('/userinfo', (req, res) => {
    res.set('Cache-Control', 'no-store');
    // Bearer token only from the Authorization header: never from the query string, where it
    // would end up in logs and browser history.
    const match = /^Bearer ([A-Za-z0-9_-]+)$/.exec(req.headers.authorization ?? '');
    const record = match && accessTokens.get(sha256(match[1]));
    const user = record && !revokedGrants.get(record.grantId) && users.bySub(record.sub);
    if (!user) return res.status(401).set('WWW-Authenticate', 'Bearer error="invalid_token"').json({ error: 'invalid_token' });

    const scope = new Set(record.scope.split(' '));
    const claims = { sub: user.sub };
    if (scope.has('profile')) Object.assign(claims, { name: user.name, preferred_username: user.username });
    if (scope.has('email')) Object.assign(claims, { email: user.email, email_verified: user.emailVerified });
    res.json(claims);
  });

  // ---------------------------------------------------------------- logout

  app.get('/logout', (req, res) => endSession(req, res, req.query, false));
  app.post('/logout', formBody, sameOrigin, (req, res) => endSession(req, res, req.body, true));

  async function endSession(req, res, params, confirmed) {
    const hint = str(params.id_token_hint);
    let hintClaims;
    if (hint) {
      try {
        // Check the signature only: an expired ID token is still an acceptable hint.
        const { payload } = await compactVerify(hint, ownKeySet);
        hintClaims = JSON.parse(new TextDecoder().decode(payload));
        if (hintClaims.iss !== issuer) throw new Error('wrong issuer');
      } catch {
        return errorPage(res, 400, 'Invalid id_token_hint.');
      }
    }

    const clientId = str(params.client_id) ?? (typeof hintClaims?.aud === 'string' ? hintClaims.aud : undefined);
    if (hintClaims && clientId && hintClaims.aud !== clientId) return errorPage(res, 400, 'id_token_hint was not issued to this client.');
    const client = clientId && clients.get(clientId);
    const postLogoutUri = str(params.post_logout_redirect_uri);
    // Same rule as redirect_uri: only exact, pre-registered targets. Otherwise it's an open redirect.
    if (postLogoutUri && !client?.post_logout_redirect_uris.includes(postLogoutUri)) {
      return errorPage(res, 400, 'post_logout_redirect_uri is not registered for this client.');
    }
    const state = str(params.state);

    const session = getSession(req);
    // Logout CSRF: without a valid hint for this exact session, a plain GET could come from any
    // website, so ask the user to confirm.
    const provenByHint = session && hintClaims && hintClaims.sid === session.sid;
    if (session && !provenByHint && !confirmed) {
      return res.type('html').send(
        page(
          'Sign out',
          `<h1>Sign out?</h1>
<p>You'll be signed out of every application that uses this account.</p>
<form method="post" action="/logout">
  ${clientId ? `<input type="hidden" name="client_id" value="${escapeHtml(clientId)}">` : ''}
  ${postLogoutUri ? `<input type="hidden" name="post_logout_redirect_uri" value="${escapeHtml(postLogoutUri)}">` : ''}
  ${state ? `<input type="hidden" name="state" value="${escapeHtml(state)}">` : ''}
  <button type="submit">Sign out everywhere</button>
</form>`,
          true,
        ),
      );
    }

    if (session) await terminateSession(req, res, session);
    if (postLogoutUri) return redirectTo(res, postLogoutUri, { state });
    res.type('html').send(page('Signed out', '<h1>Signed out</h1><p>You have been signed out of all applications.</p>', true));
  }

  async function terminateSession(req, res, session) {
    sessions.delete(sha256(parseCookies(req.headers.cookie)[SESSION_COOKIE]));
    res.clearCookie(SESSION_COOKIE, cookieOptions);
    for (const grantId of grantsBySid.get(session.sid) ?? []) revokeGrant(grantId);
    grantsBySid.delete(session.sid);
    log(`logout: ended SSO session ${session.sid} for ${session.username}; notifying ${[...session.clients].join(', ') || 'no apps'}`);
    // Single logout: tell every app that got a login from this session.
    // Production: a queue with retries, so one slow app can't hold up the logout.
    await Promise.allSettled([...session.clients].map((id) => sendBackchannelLogout(clients.get(id), session)));
  }

  async function sendBackchannelLogout(client, session) {
    if (!client?.backchannel_logout_uri) return;
    const logoutToken = await new SignJWT({ sid: session.sid, events: { [BACKCHANNEL_LOGOUT_EVENT]: {} } })
      // A distinct `typ` stops a logout token from being accepted as an ID token, and vice versa.
      .setProtectedHeader({ alg: 'RS256', kid, typ: 'logout+jwt' })
      .setIssuer(issuer)
      .setSubject(session.sub)
      .setAudience(client.client_id)
      .setIssuedAt()
      .setExpirationTime('2m')
      .setJti(randomToken(16))
      .sign(privateKey);
    try {
      const response = await fetch(client.backchannel_logout_uri, {
        method: 'POST',
        headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
        body: new URLSearchParams({ logout_token: logoutToken }),
        redirect: 'manual',
        signal: AbortSignal.timeout(3000),
      });
      log(`logout: back-channel -> ${client.client_id}: HTTP ${response.status}`);
    } catch (err) {
      log(`logout: back-channel -> ${client.client_id} failed: ${err.message}`);
    }
  }

  // ---------------------------------------------------------------- IdP home

  app.get('/', (req, res) => {
    const session = getSession(req);
    const body = session
      ? `<h1>Your account</h1>
<p>Signed in as <strong>${escapeHtml(session.username)}</strong>.</p>
<p class="muted">Apps using this session: ${escapeHtml([...session.clients].join(', ') || 'none yet')}</p>
<form method="post" action="/logout"><button type="submit">Sign out everywhere</button></form>`
      : '<h1>Identity provider</h1><p class="muted">Not signed in. Open one of the apps to sign in.</p>';
    res.type('html').send(page('Identity provider', body, true));
  });

  // ---------------------------------------------------------------- helpers

  function getSession(req) {
    const raw = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    return raw ? sessions.get(sha256(raw)) : undefined;
  }

  function startSession(req, res, user) {
    // Session fixation defence: always issue a brand-new session id after authenticating.
    const old = parseCookies(req.headers.cookie)[SESSION_COOKIE];
    if (old) sessions.delete(sha256(old));
    const raw = randomToken();
    const session = { sid: randomToken(16), sub: user.sub, username: user.username, authTime: nowSeconds(), clients: new Set() };
    sessions.set(sha256(raw), session, TTL.ssoSession);
    res.cookie(SESSION_COOKIE, raw, { ...cookieOptions, maxAge: TTL.ssoSession });
    return session;
  }

  function redirectTo(res, base, params) {
    const url = new URL(base);
    for (const [key, value] of Object.entries(params)) if (value !== undefined) url.searchParams.set(key, value);
    res.redirect(303, url.href);
  }

  function oauthError(res, error, description) {
    res.status(400).json({ error, error_description: description });
  }

  function page(title, body, narrow = false) {
    return renderPage({
      title,
      brand: 'Identity Provider <small>SSO</small>',
      body,
      narrow,
    });
  }

  function errorPage(res, status, message) {
    res.status(status).type('html').send(page('Error', `<h1>Something's wrong</h1><div class="error" role="alert">${escapeHtml(message)}</div>`, true));
  }

  app.use((err, req, res, next) => {
    log(`error: ${err.stack ?? err}`);
    if (res.headersSent) return next(err);
    errorPage(res, 500, 'Unexpected error.');
  });

  return app;
}
