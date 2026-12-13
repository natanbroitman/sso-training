// A tiny browser for tests: a cookie jar plus manual redirect following.
// Like a real browser, cookies are keyed by host only (not port).
export class Browser {
  #cookies = new Map(); // `${host}\t${path}\t${name}` -> { host, path, name, value }

  async request(url, { method = 'GET', form, headers = {} } = {}) {
    const target = new URL(url);
    const h = { ...headers };
    const cookie = this.cookieHeader(target);
    if (cookie) h.cookie = cookie;
    let body;
    if (form) {
      body = new URLSearchParams(form);
      h['content-type'] = 'application/x-www-form-urlencoded';
      h.origin ??= target.origin; // a same-origin form post
    }
    const res = await fetch(target, { method, headers: h, body, redirect: 'manual' });
    this.#store(target, res.headers.getSetCookie());
    return res;
  }

  /** Request and follow redirects. Returns the final page and every URL visited. */
  async navigate(url, options) {
    let current = new URL(url).href;
    const hops = [current];
    let res = await this.request(current, options);
    for (let i = 0; i < 15 && res.status >= 300 && res.status < 400; i++) {
      current = new URL(res.headers.get('location'), current).href;
      hops.push(current);
      res = await this.request(current); // all our redirects are 303 -> GET
    }
    return { status: res.status, url: current, hops, headers: res.headers, text: await res.text() };
  }

  cookieHeader(url) {
    return [...this.#cookies.values()]
      .filter((c) => c.host === url.hostname && url.pathname.startsWith(c.path))
      .map((c) => `${c.name}=${encodeURIComponent(c.value)}`)
      .join('; ');
  }

  rawCookie(host, name) {
    return [...this.#cookies.values()].find((c) => c.host === host && c.name === name);
  }

  #store(url, setCookies) {
    for (const header of setCookies) {
      const [pair, ...attrs] = header.split(';').map((s) => s.trim());
      const i = pair.indexOf('=');
      const name = pair.slice(0, i);
      const value = decodeURIComponent(pair.slice(i + 1));
      const attributes = Object.fromEntries(attrs.map((a) => {
        const j = a.indexOf('=');
        return j < 0 ? [a.toLowerCase(), true] : [a.slice(0, j).toLowerCase(), a.slice(j + 1)];
      }));
      const path = attributes.path ?? '/';
      const key = `${url.hostname}\t${path}\t${name}`;
      const expired = Number(attributes['max-age']) <= 0 || (attributes.expires && Date.parse(attributes.expires) <= Date.now());
      if (expired) this.#cookies.delete(key);
      else this.#cookies.set(key, { host: url.hostname, path, name, value, attributes });
    }
  }
}
