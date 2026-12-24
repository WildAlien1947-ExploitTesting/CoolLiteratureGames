import { randomBytes, scrypt as scryptCallback, createHash, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { readFileSync, mkdirSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { DatabaseSync } from 'node:sqlite';
import express from 'express';
import { rateLimit } from 'express-rate-limit';
import helmet from 'helmet';

const scrypt = promisify(scryptCallback);
const root = path.dirname(fileURLToPath(import.meta.url));
const sessionLifetime = 7 * 24 * 60 * 60 * 1000;
const passwordMinLength = 12;
const blockedPrefixes = [
  '/server.js',
  '/package',
  '/wrangler',
  '/src/',
  '/data/',
  '/node_modules/',
  '/.',
];
const run3ContentSecurityPolicy = [
  "default-src 'self' data: blob:",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "media-src 'self' data: blob:",
  "connect-src 'self'",
  "worker-src 'self' blob:",
  "frame-ancestors 'self'",
  "base-uri 'self'",
  "object-src 'none'",
].join('; ');
const eaglercraftContentSecurityPolicy = run3ContentSecurityPolicy
  .replace("'unsafe-eval'", "'unsafe-eval' 'wasm-unsafe-eval'")
  .replace("connect-src 'self'", "connect-src 'self' https: ws: wss:");
const geometryDashContentSecurityPolicy = [
  "default-src 'self' data: blob:",
  "script-src 'self' 'unsafe-inline' 'unsafe-eval' 'wasm-unsafe-eval' https://cdn.jsdelivr.net https://raw.githubusercontent.com https://unpkg.com",
  "style-src 'self' 'unsafe-inline' https:",
  "img-src 'self' data: blob: https:",
  "font-src 'self' data: https:",
  "media-src 'self' data: blob: https:",
  "connect-src 'self' data: https: ws: wss:",
  "worker-src 'self' blob: https:",
  "frame-ancestors 'self'",
  "base-uri https://cdn.jsdelivr.net",
  "object-src 'none'",
].join('; ');

export function createDatabase(dbPath = path.join(root, 'data', 'users.sqlite')) {
  if (dbPath !== ':memory:') {
    mkdirSync(path.dirname(dbPath), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec(`
    PRAGMA foreign_keys = ON;
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY,
      email TEXT NOT NULL UNIQUE,
      password_hash TEXT NOT NULL,
      created_at INTEGER NOT NULL
    );
    CREATE TABLE IF NOT EXISTS sessions (
      token_hash TEXT PRIMARY KEY,
      user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS sessions_expires_at ON sessions(expires_at);
    CREATE TABLE IF NOT EXISTS csrf_tokens (
      token_hash TEXT PRIMARY KEY,
      expires_at INTEGER NOT NULL
    );
    CREATE INDEX IF NOT EXISTS csrf_tokens_expires_at ON csrf_tokens(expires_at);
  `);
  return db;
}

function parseCookies(header = '') {
  const cookies = new Map();
  for (const part of header.split(';')) {
    const separator = part.indexOf('=');
    if (separator < 0) continue;

    const name = part.slice(0, separator).trim();
    const value = part.slice(separator + 1).trim();
    try {
      cookies.set(name, decodeURIComponent(value));
    } catch {
      continue;
    }
  }
  return cookies;
}

function tokenHash(token) {
  return createHash('sha256').update(token).digest('hex');
}

function safeEqual(first, second) {
  if (typeof first !== 'string' || typeof second !== 'string') return false;
  const firstBuffer = Buffer.from(first);
  const secondBuffer = Buffer.from(second);
  return firstBuffer.length === secondBuffer.length && timingSafeEqual(firstBuffer, secondBuffer);
}

function escapeHtml(value) {
  return value.replace(/[&<>"']/g, (character) => ({
    '&': '&amp;',
    '<': '&lt;',
    '>': '&gt;',
    '"': '&quot;',
    "'": '&#39;',
  })[character]);
}

function getCsrfToken(db) {
  const token = randomBytes(32).toString('base64url');
  const now = Date.now();
  db.prepare('DELETE FROM csrf_tokens WHERE expires_at <= ?').run(now);
  db.prepare('INSERT INTO csrf_tokens (token_hash, expires_at) VALUES (?, ?)')
    .run(tokenHash(token), now + 60 * 60 * 1000);
  return token;
}

function validCsrf(req, db) {
  const formToken = req.body?._csrf;
  const fetchSite = req.get('sec-fetch-site');

  if (fetchSite === 'cross-site' || typeof formToken !== 'string'
    || !/^[A-Za-z0-9_-]{43}$/.test(formToken)) {
    return false;
  }
  return db.prepare('DELETE FROM csrf_tokens WHERE token_hash = ? AND expires_at > ?')
    .run(tokenHash(formToken), Date.now()).changes === 1;
}

function authPage(file, messages, db) {
  return (req, res) => {
    const csrfToken = getCsrfToken(db);
    const status = typeof req.query.status === 'string' ? req.query.status : '';
    const message = messages[status] ?? '';
    const html = readFileSync(path.join(root, file), 'utf8')
      .replaceAll('__CSRF_TOKEN__', csrfToken)
      .replaceAll('__AUTH_MESSAGE__', escapeHtml(message));
    res.type('html').send(html);
  };
}

export function createApp({
  db = createDatabase(),
  secureCookies = process.env.NODE_ENV === 'production',
  enableRateLimit = true,
} = {}) {
  const app = express();
  const sessionCookieOptions = {
    httpOnly: true,
    maxAge: sessionLifetime,
    path: '/',
    sameSite: 'lax',
    secure: secureCookies,
  };
  const rateLimiter = enableRateLimit
    ? rateLimit({
      windowMs: 15 * 60 * 1000,
      limit: 10,
      standardHeaders: true,
      legacyHeaders: false,
      handler: (_req, res) => res.redirect(303, '/login?status=rate-limit'),
    })
    : (_req, _res, next) => next();

  app.use(helmet());
  app.use((req, res, next) => {
    if (blockedPrefixes.some((prefix) => req.path.startsWith(prefix))) {
      return res.status(404).send('Not found');
    }
    return next();
  });
  app.use(express.urlencoded({ extended: false, limit: '10kb' }));
  app.use((req, _res, next) => {
    const cookies = parseCookies(req.headers.cookie);
    const rawToken = cookies.get('session');
    if (rawToken && /^[A-Za-z0-9_-]{43}$/.test(rawToken)) {
      const session = db.prepare(`
        SELECT users.id, users.email, sessions.token_hash
        FROM sessions
        JOIN users ON users.id = sessions.user_id
        WHERE sessions.token_hash = ? AND sessions.expires_at > ?
      `).get(tokenHash(rawToken), Date.now());
      if (session) {
        req.user = { id: session.id, email: session.email };
        req.sessionTokenHash = session.token_hash;
      }
    }
    next();
  });

  app.get('/', (req, res) => {
    const authLink = req.user
      ? '<a class="login-btn" href="/account">My Account</a>'
      : '<a class="login-btn" href="/login">Login or Sign Up</a>';
    const html = readFileSync(path.join(root, 'index.html'), 'utf8')
      .replace('<!--AUTH_LINK-->', authLink);
    res.type('html').send(html);
  });
  const loginPage = authPage('login/index.html', {
    registered: 'Account created. You can now log in.',
    invalid: 'Email or password is incorrect.',
    'rate-limit': 'Too many attempts. Please wait and try again.',
    'csrf-error': 'Your form expired. Please try again.',
    'signed-out': 'You have been logged out.',
  }, db);
  app.get(['/login', '/login/'], loginPage);
  app.get('/login/index.html', (_req, res) => res.redirect(301, '/login'));
  const signupPage = authPage('signup/index.html', {
    unavailable: 'Unable to create an account with those details.',
    invalid: `Use a valid email and a password of at least ${passwordMinLength} characters.`,
    'rate-limit': 'Too many attempts. Please wait and try again.',
    'csrf-error': 'Your form expired. Please try again.',
  }, db);
  app.get(['/signup', '/signup/'], signupPage);
  app.get('/signup/index.html', (_req, res) => res.redirect(301, '/signup'));

  app.get('/login/style.css', (_req, res) => res.sendFile(path.join(root, 'login', 'style.css')));
  app.get('/style.css', (_req, res) => res.sendFile(path.join(root, 'style.css')));
  app.get('/logo.svg', (_req, res) => res.sendFile(path.join(root, 'logo.svg')));
  app.get('/favicon.ico', (_req, res) => res.sendFile(path.join(root, 'favicon.ico')));
  // The bundled Run 3 runtime requires eval and inline bootstrap code.
  app.use('/games/run3', (_req, res, next) => {
    res.setHeader('Content-Security-Policy', run3ContentSecurityPolicy);
    next();
  });
  app.use('/games/eaglercraft-26.3.html', (_req, res, next) => {
    res.setHeader('Content-Security-Policy', eaglercraftContentSecurityPolicy);
    next();
  });
  app.use('/games/geometry-dash.html', (_req, res, next) => {
    res.setHeader('Content-Security-Policy', geometryDashContentSecurityPolicy);
    next();
  });
  app.use('/games', express.static(path.join(root, 'games'), { index: 'index.html' }));

  app.get('/api/me', (req, res) => {
    if (!req.user) return res.status(401).json({ error: 'unauthenticated' });
    return res.json({ id: req.user.id, email: req.user.email });
  });

  app.post('/auth/register', rateLimiter, async (req, res) => {
    if (!validCsrf(req, db)) {
      return res.redirect(303, '/signup?status=csrf-error');
    }

    const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || email.length > 254
      || password.length < passwordMinLength || Buffer.byteLength(password) > 1024) {
      return res.redirect(303, '/signup?status=invalid');
    }

    const salt = randomBytes(16);
    const derivedKey = await scrypt(password, salt, 64);
    const passwordHash = `scrypt$${salt.toString('base64url')}$${derivedKey.toString('base64url')}`;
    try {
      db.prepare('INSERT INTO users (email, password_hash, created_at) VALUES (?, ?, ?)')
        .run(email, passwordHash, Date.now());
    } catch (error) {
      if (error.code === 'ERR_SQLITE_ERROR'
        && error.message.startsWith('UNIQUE constraint failed: users.email')) {
        return res.redirect(303, '/signup?status=unavailable');
      }
      throw error;
    }
    return res.redirect(303, '/login?status=registered');
  });

  app.post('/auth/login', rateLimiter, async (req, res) => {
    if (!validCsrf(req, db)) {
      return res.redirect(303, '/login?status=csrf-error');
    }

    const email = typeof req.body.email === 'string' ? req.body.email.trim().toLowerCase() : '';
    const password = typeof req.body.password === 'string' ? req.body.password : '';
    const user = db.prepare('SELECT id, email, password_hash FROM users WHERE email = ?').get(email);
    let passwordMatches = false;

    if (user && Buffer.byteLength(password) <= 1024) {
      const [, saltValue, hashValue] = user.password_hash.split('$');
      const expectedHash = Buffer.from(hashValue, 'base64url');
      const actualHash = await scrypt(password, Buffer.from(saltValue, 'base64url'), expectedHash.length);
      passwordMatches = safeEqual(actualHash.toString('base64url'), hashValue);
    }

    if (!passwordMatches) {
      return res.redirect(303, '/login?status=invalid');
    }

    if (req.sessionTokenHash) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.sessionTokenHash);
    }
    const token = randomBytes(32).toString('base64url');
    db.prepare('INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)')
      .run(tokenHash(token), user.id, Date.now() + sessionLifetime);
    res.cookie('session', token, sessionCookieOptions);
    return res.redirect(303, '/account');
  });

  app.get('/account', (req, res) => {
    if (!req.user) return res.redirect(303, '/login');
    const csrfToken = getCsrfToken(db);
    const html = readFileSync(path.join(root, 'account/index.html'), 'utf8')
      .replaceAll('__CSRF_TOKEN__', csrfToken)
      .replaceAll('__EMAIL__', escapeHtml(req.user.email));
    return res.type('html').send(html);
  });

  app.post('/auth/logout', (req, res) => {
    if (!validCsrf(req, db)) {
      return res.status(403).send('Invalid request token. Reload the page and try again.');
    }
    if (req.sessionTokenHash) {
      db.prepare('DELETE FROM sessions WHERE token_hash = ?').run(req.sessionTokenHash);
    }
    res.clearCookie('session', { ...sessionCookieOptions, maxAge: undefined });
    return res.redirect(303, '/login?status=signed-out');
  });

  app.get('/health', (_req, res) => res.json({ status: 'ok' }));

  app.use((_req, res) => res.status(404).send('Not found'));
  app.use((error, _req, res, _next) => {
    console.error('Request failed:', error);
    res.status(500).send('Internal server error');
  });

  return app;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  const app = createApp();
  const port = Number(process.env.PORT ?? 3000);
  app.listen(port, () => {
    console.log(`Local CoolLiteratureGames server listening at http://localhost:${port}`);
  });
}
```[cite: 1]

This still won't deploy as-is to Cloudflare Workers because `server.js` uses Express, `node:sqlite`, and `app.listen()`[cite: 1].
