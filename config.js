// Central configuration for the IdP and both client apps.
//
// The client secrets below are DEV-ONLY defaults. In production they come from a
// secret manager (or are replaced by private_key_jwt / mTLS client authentication)
// and never live in source control.

export function buildConfig({ idpPort = 4000, appAPort = 3001, appBPort = 3002, host = 'localhost' } = {}) {
  const env = process.env;
  const issuer = env.IDP_ISSUER ?? `http://${host}:${idpPort}`;

  const apps = {
    a: {
      id: 'app-a',
      clientId: 'app-a',
      clientSecret: env.APP_A_CLIENT_SECRET ?? 'dev-only-secret-app-a-0f8e2c7d9b',
      name: 'Notes',
      tagline: 'App A',
      baseUrl: env.APP_A_URL ?? `http://${host}:${appAPort}`,
      // Browsers do NOT isolate cookies by port, so every app on localhost needs its own cookie names.
      cookiePrefix: 'app_a',
      accent: '#2563eb',
    },
    b: {
      id: 'app-b',
      clientId: 'app-b',
      clientSecret: env.APP_B_CLIENT_SECRET ?? 'dev-only-secret-app-b-6a1d4f3e8c',
      name: 'Calendar',
      tagline: 'App B',
      baseUrl: env.APP_B_URL ?? `http://${host}:${appBPort}`,
      cookiePrefix: 'app_b',
      accent: '#059669',
    },
  };
  apps.a.peer = { name: apps.b.name, url: apps.b.baseUrl };
  apps.b.peer = { name: apps.a.name, url: apps.a.baseUrl };

  // What the IdP knows about each client: its registration.
  const clients = Object.values(apps).map((app) => ({
    client_id: app.clientId,
    client_secret: app.clientSecret,
    name: `${app.name} (${app.tagline})`,
    redirect_uris: [`${app.baseUrl}/callback`],
    post_logout_redirect_uris: [`${app.baseUrl}/`],
    backchannel_logout_uri: `${app.baseUrl}/backchannel-logout`,
  }));

  return {
    secureCookies: env.NODE_ENV === 'production',
    idp: { issuer, accent: '#7c3aed', clients },
    apps,
  };
}
