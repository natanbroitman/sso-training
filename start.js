// Starts the IdP and both client apps.
//   node start.js            -> all three in one process
//   node start.js idp        -> only the IdP (likewise app-a, app-b)
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { buildConfig } from './config.js';
import { createIdp } from './idp/server.js';
import { createClientApp } from './client/oidc-client.js';

function listen(app, baseUrl) {
  const port = Number(new URL(baseUrl).port);
  return new Promise((resolve, reject) => {
    // Bind to localhost only: these are dev servers with demo credentials.
    const server = app.listen(port, 'localhost', (err) => (err ? reject(err) : resolve(server)));
  });
}

export async function startServers(config = buildConfig(), only = ['idp', 'app-a', 'app-b']) {
  const servers = [];
  if (only.includes('idp')) {
    const idp = await createIdp({ ...config.idp, secureCookies: config.secureCookies });
    servers.push(await listen(idp, config.idp.issuer));
  }
  for (const app of Object.values(config.apps)) {
    if (!only.includes(app.id)) continue;
    const client = createClientApp({ ...app, issuer: config.idp.issuer, secureCookies: config.secureCookies });
    servers.push(await listen(client, app.baseUrl));
  }
  return async function stop() {
    await Promise.all(servers.map((s) => new Promise((resolve) => { s.closeAllConnections(); s.close(resolve); })));
  };
}

const isEntryPoint = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isEntryPoint) {
  const config = buildConfig();
  const only = process.argv.slice(2);
  await startServers(config, only.length ? only : undefined);
  console.log(`
  Identity provider  ${config.idp.issuer}
  App A (Notes)      ${config.apps.a.baseUrl}
  App B (Calendar)   ${config.apps.b.baseUrl}

  Demo users: alice / correct-horse-alice    bob / correct-horse-bob
`);
}
