// End-to-end tests: real HTTP against the IdP and both apps.
import { after, before, describe, test } from 'node:test';
import assert from 'node:assert/strict';
import { createRemoteJWKSet, jwtVerify } from 'jose';
import { buildConfig } from '../config.js';
import { startServers } from '../start.js';
import { DEMO_USERS } from '../idp/store.js';
import { randomToken, sha256b64url } from '../shared/http.js';
import { Browser } from './browser.js';

process.env.SSO_LOG = 'off';
const config = buildConfig({ idpPort: 14000, appAPort: 13001, appBPort: 13002 });
const IDP = config.idp.issuer;
const APP_A = config.apps.a;
const APP_B = config.apps.b;
const [ALICE, BOB] = DEMO_USERS;

let stop;
before(async () => {
  stop = await startServers(config);
});
after(() => stop());

// ------------------------------------------------------------------ helpers

const hiddenField = (html, name) => new RegExp(`name="${name}" value="([^"]+)"`).exec(html)?.[1];

/** Open an app's protected page and complete the IdP login form. */
async function signIn(browser, app, user = ALICE, password = user.password) {
  const loginPage = await browser.navigate(`${app.baseUrl}/profile`);
  assert.ok(loginPage.url.startsWith(`${IDP}/authorize?`), 'expected to land on the IdP login page');
  return browser.navigate(`${IDP}/login`, {
    method: 'POST',
    form: { login_id: hiddenField(loginPage.text, 'login_id'), username: user.username, password },
  });
}

/** Call /authorize directly as a signed-in browser and capture the code (playing the client). */
async function authorize(browser, app, overrides = {}) {
  const codeVerifier = randomToken(32);
  const params = new URLSearchParams({
    response_type: 'code',
    client_id: app.clientId,
    redirect_uri: `${app.baseUrl}/callback`,
    scope: 'openid profile email offline_access',
    state: 'test-state',
    nonce: 'test-nonce',
    code_challenge: sha256b64url(codeVerifier),
    code_challenge_method: 'S256',
    ...overrides,
  });
  const res = await browser.request(`${IDP}/authorize?${params}`);
  const location = res.headers.get('location') ? new URL(res.headers.get('location')) : null;
  return { res, location, code: location?.searchParams.get('code'), codeVerifier };
}

async function token(app, params, secret = app.clientSecret) {
  const res = await fetch(`${IDP}/token`, {
    method: 'POST',
    headers: {
      Authorization: `Basic ${Buffer.from(`${app.clientId}:${secret}`).toString('base64')}`,
      'Content-Type': 'application/x-www-form-urlencoded',
    },
    body: new URLSearchParams(params),
  });
  return { status: res.status, body: await res.json() };
}

const redeem = (app, code, codeVerifier) =>
  token(app, { grant_type: 'authorization_code', code, redirect_uri: `${app.baseUrl}/callback`, code_verifier: codeVerifier });

const userinfo = (accessToken) => fetch(`${IDP}/userinfo`, { headers: { Authorization: `Bearer ${accessToken}` } });

// ------------------------------------------------------------------ the happy path

describe('single sign-on', () => {
  test('signing in to App A also signs you in to App B, with no second password prompt', async () => {
    const browser = new Browser();
    const a = await signIn(browser, APP_A);
    assert.equal(a.status, 200);
    assert.equal(a.url, `${APP_A.baseUrl}/profile`);
    assert.match(a.text, /Hello, Alice Anderson/);

    const b = await browser.navigate(`${APP_B.baseUrl}/profile`);
    assert.equal(b.status, 200);
    assert.equal(b.url, `${APP_B.baseUrl}/profile`);
    assert.match(b.text, /Hello, Alice Anderson/);
    assert.ok(b.hops.some((u) => u.startsWith(`${IDP}/authorize`)), 'App B went through the IdP');
    assert.ok(!b.hops.some((u) => u.startsWith(`${IDP}/login`)), 'but no login form was submitted');
  });

  test('signing out of App A signs you out of App B too (back-channel logout)', async () => {
    const browser = new Browser();
    await signIn(browser, APP_A);
    await browser.navigate(`${APP_B.baseUrl}/profile`);

    const out = await browser.navigate(`${APP_A.baseUrl}/logout`, { method: 'POST', form: {} });
    assert.equal(out.url, `${APP_A.baseUrl}/`, 'returned to the registered post-logout URI');

    const b = await browser.navigate(`${APP_B.baseUrl}/profile`);
    assert.ok(b.url.startsWith(`${IDP}/authorize?`), 'App B session is gone and the IdP asks for a password again');
    assert.match(b.text, /name="password"/);
  });

  test('ID token is RS256-signed and carries iss, aud, nonce and sid', async () => {
    const browser = new Browser();
    await signIn(browser, APP_A);
    const { code, codeVerifier } = await authorize(browser, APP_A);
    const { status, body } = await redeem(APP_A, code, codeVerifier);
    assert.equal(status, 200);

    const keys = createRemoteJWKSet(new URL(`${IDP}/jwks`));
    const { payload, protectedHeader } = await jwtVerify(body.id_token, keys, { issuer: IDP, audience: APP_A.clientId });
    assert.equal(protectedHeader.alg, 'RS256');
    assert.equal(payload.sub, ALICE.sub);
    assert.equal(payload.nonce, 'test-nonce');
    assert.ok(payload.sid && payload.auth_time);
    assert.equal(payload.email, undefined, 'profile claims come from /userinfo, not the ID token');
  });
});

// ------------------------------------------------------------------ authorization endpoint

describe('authorization request validation', () => {
  test('discovery advertises only the code flow and PKCE S256; JWKS has no private key material', async () => {
    const meta = await (await fetch(`${IDP}/.well-known/openid-configuration`)).json();
    assert.equal(meta.issuer, IDP);
    assert.deepEqual(meta.response_types_supported, ['code']);
    assert.deepEqual(meta.code_challenge_methods_supported, ['S256']);
    const { keys } = await (await fetch(meta.jwks_uri)).json();
    assert.ok(keys[0].kid);
    for (const privateMember of ['d', 'p', 'q', 'dp', 'dq', 'qi']) assert.equal(keys[0][privateMember], undefined);
  });

  test('an unregistered redirect_uri gets an error page, never a redirect', async () => {
    const { res } = await authorize(new Browser(), APP_A, { redirect_uri: 'https://attacker.example/callback' });
    assert.equal(res.status, 400);
    assert.equal(res.headers.get('location'), null);
  });

  test('a redirect_uri that only partly matches is rejected (exact match only)', async () => {
    const { res } = await authorize(new Browser(), APP_A, { redirect_uri: `${APP_A.baseUrl}/callback/../evil` });
    assert.equal(res.status, 400);
  });

  test('PKCE is mandatory, and the plain method is refused', async () => {
    for (const method of ['plain', '']) {
      const { location } = await authorize(new Browser(), APP_A, { code_challenge_method: method });
      assert.equal(location.origin + location.pathname, `${APP_A.baseUrl}/callback`);
      assert.equal(location.searchParams.get('error'), 'invalid_request');
      assert.equal(location.searchParams.get('iss'), IDP);
    }
  });

  test('prompt=none without an IdP session returns login_required', async () => {
    const { location } = await authorize(new Browser(), APP_A, { prompt: 'none' });
    assert.equal(location.searchParams.get('error'), 'login_required');
  });
});

// ------------------------------------------------------------------ token endpoint

describe('token endpoint', () => {
  test('a wrong PKCE verifier fails, and burns the code so the right one fails afterwards too', async () => {
    const browser = new Browser();
    await signIn(browser, APP_A);
    const { code, codeVerifier } = await authorize(browser, APP_A);

    const wrong = await redeem(APP_A, code, randomToken(32));
    assert.equal(wrong.status, 400);
    assert.equal(wrong.body.error, 'invalid_grant');

    const retry = await redeem(APP_A, code, codeVerifier);
    assert.equal(retry.body.error, 'invalid_grant');
  });

  test('replaying a code fails and revokes the tokens already issued from it', async () => {
    const browser = new Browser();
    await signIn(browser, APP_A);
    const { code, codeVerifier } = await authorize(browser, APP_A);

    const first = await redeem(APP_A, code, codeVerifier);
    assert.equal(first.status, 200);
    assert.equal((await userinfo(first.body.access_token)).status, 200);

    const replay = await redeem(APP_A, code, codeVerifier);
    assert.equal(replay.body.error, 'invalid_grant');
    assert.equal((await userinfo(first.body.access_token)).status, 401, 'access token revoked');
  });

  test("a code issued to App A can't be redeemed by App B", async () => {
    const browser = new Browser();
    await signIn(browser, APP_A);
    const { code, codeVerifier } = await authorize(browser, APP_A);
    const stolen = await token(APP_B, { grant_type: 'authorization_code', code, redirect_uri: `${APP_A.baseUrl}/callback`, code_verifier: codeVerifier });
    assert.equal(stolen.body.error, 'invalid_grant');
  });

  test('a wrong client secret is rejected with 401 invalid_client', async () => {
    const res = await token(APP_A, { grant_type: 'refresh_token', refresh_token: 'x' }, 'not-the-secret');
    assert.equal(res.status, 401);
    assert.equal(res.body.error, 'invalid_client');
  });

  test('refresh tokens rotate; reusing an old one revokes the whole grant', async () => {
    const browser = new Browser();
    await signIn(browser, APP_A);
    const { code, codeVerifier } = await authorize(browser, APP_A);
    const initial = (await redeem(APP_A, code, codeVerifier)).body;

    const rotated = await token(APP_A, { grant_type: 'refresh_token', refresh_token: initial.refresh_token });
    assert.equal(rotated.status, 200);
    assert.notEqual(rotated.body.refresh_token, initial.refresh_token);

    const reuse = await token(APP_A, { grant_type: 'refresh_token', refresh_token: initial.refresh_token });
    assert.equal(reuse.body.error, 'invalid_grant');

    const afterReuse = await token(APP_A, { grant_type: 'refresh_token', refresh_token: rotated.body.refresh_token });
    assert.equal(afterReuse.body.error, 'invalid_grant', 'the newest refresh token is revoked too');
    assert.equal((await userinfo(rotated.body.access_token)).status, 401);
  });

  test('token responses are marked no-store', async () => {
    const res = await fetch(`${IDP}/token`, { method: 'POST' });
    assert.equal(res.headers.get('cache-control'), 'no-store');
  });
});

// ------------------------------------------------------------------ login form

describe('login form', () => {
  test('wrong password and unknown user get the same answer', async () => {
    const wrongPassword = await signIn(new Browser(), APP_A, ALICE, 'nope');
    const unknownUser = await signIn(new Browser(), APP_A, { username: 'mallory', password: 'nope' });
    assert.equal(wrongPassword.status, 401);
    assert.equal(unknownUser.status, 401);
    assert.match(wrongPassword.text, /Invalid username or password/);
    assert.match(unknownUser.text, /Invalid username or password/);
  });

  test('after 5 failures the account is throttled, even with the right password', async () => {
    const browser = new Browser();
    let page = await browser.navigate(`${APP_B.baseUrl}/profile`);
    for (let i = 0; i < 5; i++) {
      page = await browser.navigate(`${IDP}/login`, { method: 'POST', form: { login_id: hiddenField(page.text, 'login_id'), username: BOB.username, password: 'wrong' } });
      assert.equal(page.status, 401);
    }
    page = await browser.navigate(`${IDP}/login`, { method: 'POST', form: { login_id: hiddenField(page.text, 'login_id'), username: BOB.username, password: BOB.password } });
    assert.equal(page.status, 429);
  });

  test('login CSRF: a login POST without the browser-binding cookie is refused', async () => {
    const victim = new Browser();
    const attacker = new Browser();
    const page = await attacker.navigate(`${APP_A.baseUrl}/profile`);
    // The attacker gets a victim's browser to submit the attacker's own login request.
    const res = await victim.request(`${IDP}/login`, { method: 'POST', form: { login_id: hiddenField(page.text, 'login_id'), username: ALICE.username, password: ALICE.password } });
    assert.equal(res.status, 400);
  });

  test('a cross-origin POST to the login endpoint is refused', async () => {
    const browser = new Browser();
    const page = await browser.navigate(`${APP_A.baseUrl}/profile`);
    const res = await browser.request(`${IDP}/login`, {
      method: 'POST',
      headers: { origin: 'https://attacker.example' },
      form: { login_id: hiddenField(page.text, 'login_id'), username: ALICE.username, password: ALICE.password },
    });
    assert.equal(res.status, 403);
  });

  test('the login page cannot be framed and session cookies are HttpOnly + SameSite', async () => {
    const browser = new Browser();
    const page = await browser.navigate(`${APP_A.baseUrl}/profile`);
    assert.match(page.headers.get('content-security-policy'), /frame-ancestors 'none'/);
    assert.equal(page.headers.get('x-frame-options'), 'DENY');

    await browser.navigate(`${IDP}/login`, { method: 'POST', form: { login_id: hiddenField(page.text, 'login_id'), username: ALICE.username, password: ALICE.password } });
    const host = new URL(IDP).hostname;
    for (const name of ['idp_session', 'app_a_session']) {
      const cookie = browser.rawCookie(host, name);
      assert.ok(cookie, `${name} set`);
      assert.equal(cookie.attributes.httponly, true);
      assert.equal(cookie.attributes.samesite, 'Lax');
    }
  });
});

// ------------------------------------------------------------------ client app

describe('client app', () => {
  test('callback with a state this browser never started is rejected', async () => {
    const res = await new Browser().request(`${APP_A.baseUrl}/callback?code=abc&state=forged&iss=${encodeURIComponent(IDP)}`);
    assert.equal(res.status, 400);
  });

  test('a callback whose state matches but whose iss is different is rejected (mix-up defence)', async () => {
    const browser = new Browser();
    const loginRedirect = await browser.request(`${APP_A.baseUrl}/login`);
    const state = new URL(loginRedirect.headers.get('location')).searchParams.get('state');
    const res = await browser.request(`${APP_A.baseUrl}/callback?code=abc&state=${state}&iss=${encodeURIComponent('https://other-idp.example')}`);
    assert.equal(res.status, 400);
  });

  test('returnTo cannot send the user to another site after login', async () => {
    const browser = new Browser();
    const page = await browser.navigate(`${APP_A.baseUrl}/login?returnTo=${encodeURIComponent('//attacker.example/phish')}`);
    const done = await browser.navigate(`${IDP}/login`, { method: 'POST', form: { login_id: hiddenField(page.text, 'login_id'), username: ALICE.username, password: ALICE.password } });
    assert.equal(done.url, `${APP_A.baseUrl}/`);
  });

  test('a cross-origin POST to the app logout endpoint is refused', async () => {
    const res = await new Browser().request(`${APP_A.baseUrl}/logout`, { method: 'POST', form: {}, headers: { origin: 'https://attacker.example' } });
    assert.equal(res.status, 403);
  });

  test('a forged back-channel logout token is rejected', async () => {
    const res = await fetch(`${APP_A.baseUrl}/backchannel-logout`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
      body: new URLSearchParams({ logout_token: 'eyJhbGciOiJub25lIn0.eyJzaWQiOiJ4In0.' }),
    });
    assert.equal(res.status, 400);
  });

  test('"Rotate tokens" refreshes the access token and keeps the user signed in', async () => {
    const browser = new Browser();
    await signIn(browser, APP_A);
    const page = await browser.navigate(`${APP_A.baseUrl}/refresh`, { method: 'POST', form: {} });
    assert.equal(page.url, `${APP_A.baseUrl}/profile`);
    assert.match(page.text, /refreshes so far<\/th><td>1</);
  });
});
