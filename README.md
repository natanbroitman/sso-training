# sso-training

Single sign-on with **OpenID Connect**, built by hand so every security decision is visible
and can be explained. It has three parts:

| Part | URL | Role |
|---|---|---|
| Identity provider (IdP) | http://localhost:4000 | Signs users in, issues tokens (`idp/`) |
| App A, "Notes" | http://localhost:3001 | Client app / relying party (`client/`, configured in `config.js`) |
| App B, "Calendar" | http://localhost:3002 | A second client app on the same IdP |

Sign in to App A, open App B, and you're already signed in. Sign out of either, and you're signed out of both.

## Run it

Requires Node.js 20.11 or later.

```bash
npm install
npm start          # IdP + both apps; or: npm run idp / npm run app-a / npm run app-b
npm test           # end-to-end tests of the flows and the attacks they defend against
```

Demo users (dev only): `alice` / `correct-horse-alice`, `bob` / `correct-horse-bob`.

**Demo script:** open http://localhost:3001 → *Sign in with SSO* → log in as alice → *Open Calendar*
(no password prompt) → *Rotate tokens* → *Sign out everywhere* → reload Calendar: you're signed out.
Watch the terminal: every step is logged.

## The flow

Authorization Code flow with PKCE. Both apps are confidential clients using the
backend-for-frontend pattern: tokens stay on the app server, and the browser only has an HttpOnly cookie.

```mermaid
sequenceDiagram
    autonumber
    actor U as Browser
    participant A as App A (3001)
    participant B as App B (3002)
    participant I as IdP (4000)

    U->>A: GET /profile (no session)
    A->>A: create state, nonce, code_verifier and store them server-side
    A-->>U: 303 to IdP /authorize?code_challenge=S256(verifier)&state&nonce
    U->>I: GET /authorize
    I->>I: check client_id + exact redirect_uri, require PKCE S256
    I-->>U: login form (bound to this browser)
    U->>I: POST /login (username, password)
    I->>I: scrypt verify, throttle, new SSO session cookie
    I-->>U: 303 to A /callback?code&state&iss
    U->>A: GET /callback
    A->>A: check state against the cookie, iss against the expected IdP
    A->>I: POST /token (Basic client auth, code, code_verifier)
    I-->>A: id_token (RS256), access_token, refresh_token
    A->>A: verify ID token (sig, iss, aud, exp, nonce), new app session
    A-->>U: 303 /profile with session cookie (HttpOnly, SameSite=Lax)

    Note over U,I: Single sign-on into App B
    U->>B: GET /profile (no session)
    B-->>U: 303 to IdP /authorize
    U->>I: GET /authorize (with IdP session cookie)
    I-->>U: 303 to B /callback?code (no login form)
    U->>B: GET /callback → token exchange → B session

    Note over U,I: Single logout
    U->>A: POST /logout
    A-->>U: 303 to IdP /logout?id_token_hint&post_logout_redirect_uri
    I->>A: POST /backchannel-logout (signed logout_token)
    I->>B: POST /backchannel-logout (signed logout_token)
    I-->>U: 303 back to App A
```

## Code map

```
config.js              client registrations, URLs, dev secrets
start.js               starts the IdP and the apps
idp/server.js          the IdP: discovery, JWKS, /authorize, /login, /token, /userinfo, /logout
idp/store.js           users and password hashing (scrypt)
client/oidc-client.js  the relying party used by both apps
shared/http.js         cookies, TTL store, security headers, CSRF origin check
test/sso.test.js       end-to-end tests (real HTTP against all three servers)
```

## Security controls and why they're there

### Authorization request (`/authorize`)
| Control | Stops |
|---|---|
| Exact-match `redirect_uri` checked **before** any redirect; errors otherwise shown as a page | Codes sent to an attacker's site; the IdP becoming an open redirector |
| Only `response_type=code` (no implicit flow) | Tokens in URLs, browser history and Referer headers |
| PKCE required, `S256` only | A stolen authorization code being redeemed |
| `state` required, checked against a cookie on the client | CSRF on the callback (attacker's code injected into the victim's session) |
| `nonce` required and checked in the ID token | ID token replay |
| `iss` in the authorization response (RFC 9207), checked by the client | Mix-up attacks when a client trusts several IdPs |

### Login (`/login`)
| Control | Stops |
|---|---|
| scrypt password hashes with random salts | Cheap cracking of a leaked user table |
| Hash comparison even for unknown users, one generic error message | Username enumeration by response time or text |
| Throttle per (IP, username) | Online brute force, without letting outsiders lock users out |
| Pending login bound to a browser cookie + Origin check | Login CSRF (being signed in to the attacker's account) |
| New session id after login | Session fixation |
| `frame-ancestors 'none'` and `X-Frame-Options: DENY` | Clickjacking the login form |

### Tokens (`/token`, `/userinfo`)
| Control | Stops |
|---|---|
| Codes: random, 60 s, single use, burned on the first attempt | Code replay and guessing |
| Replayed code revokes everything issued from it | Damage from a code that leaked |
| Code bound to `client_id` + `redirect_uri` | One client redeeming another's code |
| Refresh token rotation + reuse detection (revokes the grant) | Stolen refresh tokens staying useful |
| Short-lived opaque access tokens (5 min) | Long-lived damage; opaque tokens can be revoked instantly |
| Only hashes of codes, tokens and session ids are stored | A database leak exposing usable credentials |
| `Cache-Control: no-store` on token responses | Tokens kept in caches |
| Constant-time comparisons | Timing attacks on secrets |

### Client app
| Control | Stops |
|---|---|
| Tokens held server-side (backend for frontend); HttpOnly cookie only | XSS stealing tokens from localStorage |
| ID token check: signature, `alg` allow-list, `iss`, `aud`, `exp`, age, `nonce`, `azp` | Forged, replayed or misdirected tokens; `alg: none` |
| Keys from JWKS by `kid`, refetched on an unknown `kid` | Breaking during IdP key rotation |
| `userinfo.sub` must equal the ID token's `sub` | Swapped user data |
| `returnTo` limited to local paths | Open redirect after login |
| `SameSite=Lax` cookies + Origin check on POST | CSRF on logout and refresh |
| Single-flight refresh | Concurrent refreshes setting off reuse detection |
| Back-channel logout token: signature, `typ=logout+jwt`, event claim, no `nonce`, `jti` replay cache | Forged or replayed logout requests |

## Interview talking points

- **OAuth 2.0 vs OIDC.** OAuth is *authorization*: an access token for calling APIs. OIDC adds
  *authentication*: the ID token says who logged in, when and how. Never call an API with an ID token,
  and never treat an access token as proof of who the user is.
- **Why PKCE if the client has a secret?** The secret protects the token endpoint. PKCE ties the code to
  the browser session that started the flow, which also stops authorization code *injection*. OAuth 2.1
  and RFC 9700 require PKCE for every client.
- **What makes it "single" sign-on?** The IdP's own session cookie. Each app still has its own
  session and runs the flow, but the IdP skips the login form.
- **Local logout vs single logout.** Deleting an app's cookie only ends that app's session. Single
  logout needs the IdP to end its session and tell every app: back-channel (server-to-server, reliable)
  or front-channel (iframes, blocked by third-party cookie restrictions).
- **SameSite=Lax vs Strict.** The IdP → app callback is a cross-site top-level GET, which Lax allows and
  Strict blocks. `form_post` response mode is a cross-site POST, which needs `SameSite=None; Secure`.
- **Opaque vs JWT access tokens.** JWTs are checked locally (fast, scales) but can't be revoked until they
  expire. Opaque tokens need introspection but can be revoked instantly. Short JWT lifetimes are the usual compromise.
- **SAML vs OIDC.** SAML: XML assertions, browser POST, common in enterprises. OIDC: JSON/JWT, REST,
  better for mobile and SPAs. Same ideas: IdP, service provider, signed assertion, audience restriction.
- **Cookies don't isolate ports.** Both apps share `localhost`, so their cookies are sent to each other.
  That's why every app here has its own cookie names. In production, use separate hostnames and `__Host-` cookies.

## What production would add

- HTTPS everywhere, `Secure` and `__Host-` cookies, HSTS.
- Sessions, codes and tokens in Redis or a database (they're in memory here), so they survive restarts and work across instances.
- Signing keys in a KMS/HSM, with scheduled rotation (old and new keys both in the JWKS during the overlap).
- `private_key_jwt` or mTLS client authentication instead of shared secrets. DPoP or mTLS to sender-constrain tokens.
- MFA / passkeys, breached-password checks, account lockout policy, audit logging, consent screens.
- Back-channel logout delivered through a queue with retries. Token revocation (RFC 7009) and introspection (RFC 7662) endpoints.
- Use a certified library or product (e.g. `openid-client`, Keycloak, Auth0, Okta) rather than hand-written OIDC.
  This repo is for learning how it works.
