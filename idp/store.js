// User directory and credential hashing for the IdP.
import crypto from 'node:crypto';

// scrypt is memory-hard, which makes GPU cracking of a leaked password table expensive.
// OWASP suggests N=2^17 for production; 2^14 keeps this demo (and its tests) fast.
const SCRYPT = { N: 2 ** 14, r: 8, p: 1, maxmem: 64 * 1024 * 1024 };
const MAX_PASSWORD_LENGTH = 1024; // bound the work an attacker can make us do per request

export function hashPassword(password) {
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, 32, SCRYPT);
  return `scrypt$${salt.toString('base64url')}$${hash.toString('base64url')}`;
}

export function verifyPassword(password, stored) {
  const [scheme, salt, hash] = stored.split('$');
  if (scheme !== 'scrypt' || typeof password !== 'string' || password.length > MAX_PASSWORD_LENGTH) return false;
  const expected = Buffer.from(hash, 'base64url');
  const actual = crypto.scryptSync(password, Buffer.from(salt, 'base64url'), expected.length, SCRYPT);
  return crypto.timingSafeEqual(actual, expected);
}

// Used when the username doesn't exist, so the response takes the same time either way
// (otherwise timing reveals which usernames are real).
const DUMMY_HASH = hashPassword(crypto.randomBytes(16).toString('hex'));

// DEV-ONLY demo accounts. `sub` is a stable, opaque, never-reassigned identifier:
// apps must key users on (iss, sub), never on email or username, which can change.
export const DEMO_USERS = [
  {
    sub: '8f14e45f-ceea-467f-a8f7-5f3d0b9a2c11',
    username: 'alice',
    password: 'correct-horse-alice',
    name: 'Alice Anderson',
    email: 'alice@example.com',
  },
  {
    sub: 'c9f0f895-fb98-4b5d-9b6e-7a1e2c3d4f22',
    username: 'bob',
    password: 'correct-horse-bob',
    name: 'Bob Brown',
    email: 'bob@example.com',
  },
];

export function createUserStore(seed = DEMO_USERS) {
  const byUsername = new Map();
  const bySub = new Map();
  for (const u of seed) {
    const user = {
      sub: u.sub,
      username: u.username,
      name: u.name,
      email: u.email,
      emailVerified: true,
      passwordHash: hashPassword(u.password),
    };
    byUsername.set(user.username, user);
    bySub.set(user.sub, user);
  }

  return {
    authenticate(username, password) {
      const user = byUsername.get(username);
      const ok = verifyPassword(password, user?.passwordHash ?? DUMMY_HASH);
      return user && ok ? user : null;
    },
    bySub: (sub) => bySub.get(sub),
  };
}
