import assert from 'node:assert/strict';
import { once } from 'node:events';
import { test } from 'node:test';
import { createApp, createDatabase } from '../server.js';

async function startServer(t, { secureCookies = false } = {}) {
  const db = createDatabase(':memory:');
  const app = createApp({ db, secureCookies, enableRateLimit: false });
  const server = app.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(async () => {
    server.closeAllConnections();
    await new Promise((resolve) => server.close(resolve));
    db.close();
  });
  return `http://127.0.0.1:${server.address().port}`;
}

function mergeCookies(response, current = '') {
  const next = response.headers.getSetCookie().map((cookie) => cookie.split(';', 1)[0]);
  return [...current.split(';').map((cookie) => cookie.trim()).filter(Boolean), ...next].join('; ');
}

async function getCsrf(base, path, cookies = '') {
  const response = await fetch(`${base}${path}`, {
    headers: cookies ? { cookie: cookies } : {},
    redirect: 'manual',
  });
  const html = await response.text();
  const token = html.match(/name="_csrf" value="([^"]+)"/)?.[1];
  assert.ok(token, `expected a CSRF token in ${path}`);
  return { token, cookies: mergeCookies(response, cookies) };
}

async function postForm(base, path, token, cookies, fields = {}, options = {}) {
  const headers = {
    cookie: cookies,
    origin: options.origin ?? base,
    'content-type': 'application/x-www-form-urlencoded',
  };
  if (options.fetchSite) headers['sec-fetch-site'] = options.fetchSite;
  return fetch(`${base}${path}`, {
    method: 'POST',
    headers,
    body: new URLSearchParams({ ...fields, _csrf: token }),
    redirect: 'manual',
  });
}

test('registers, logs in, exposes the current user, and logs out', async (t) => {
  const base = await startServer(t);
  const signupForm = await getCsrf(base, '/signup');

  const registration = await postForm(base, '/auth/register', signupForm.token, signupForm.cookies, {
    email: 'Player@example.com',
    password: 'a-long-test-password',
  });
  assert.equal(registration.status, 303);
  assert.equal(registration.headers.get('location'), '/login?status=registered');

  const loginForm = await getCsrf(base, '/login', signupForm.cookies);
  const login = await postForm(base, '/auth/login', loginForm.token, loginForm.cookies, {
    email: 'player@example.com',
    password: 'a-long-test-password',
  });
  assert.equal(login.status, 303);
  assert.equal(login.headers.get('location'), '/account');
  const cookies = mergeCookies(login, loginForm.cookies);

  const currentUser = await fetch(`${base}/api/me`, { headers: { cookie: cookies } });
  assert.equal(currentUser.status, 200);
  assert.deepEqual(await currentUser.json(), { id: 1, email: 'player@example.com' });

  const account = await fetch(`${base}/account`, { headers: { cookie: cookies } });
  assert.match(await account.text(), /player@example\.com/);

  const logoutForm = await getCsrf(base, '/account', cookies);
  const logout = await postForm(base, '/auth/logout', logoutForm.token, logoutForm.cookies);
  assert.equal(logout.status, 303);
  assert.equal(logout.headers.get('location'), '/login?status=signed-out');

  const anonymousUser = await fetch(`${base}/api/me`, { headers: { cookie: logoutForm.cookies } });
  assert.equal(anonymousUser.status, 401);
});

test('rejects duplicate accounts and invalid credentials without creating a session', async (t) => {
  const base = await startServer(t);
  const signupForm = await getCsrf(base, '/signup');
  const account = {
    email: 'player@example.com',
    password: 'a-long-test-password',
  };

  const firstSignup = await postForm(base, '/auth/register', signupForm.token, signupForm.cookies, account);
  assert.equal(firstSignup.status, 303);
  const duplicateForm = await getCsrf(base, '/signup');
  const duplicateSignup = await postForm(base, '/auth/register', duplicateForm.token, duplicateForm.cookies, account);
  assert.equal(duplicateSignup.headers.get('location'), '/signup?status=unavailable');

  const loginForm = await getCsrf(base, '/login', signupForm.cookies);
  const invalidLogin = await postForm(base, '/auth/login', loginForm.token, loginForm.cookies, {
    ...account,
    password: 'not-the-password',
  });
  assert.equal(invalidLogin.headers.get('location'), '/login?status=invalid');
  assert.equal(invalidLogin.headers.get('set-cookie'), null);
});

test('rejects signup with a weak password and a mismatched CSRF token', async (t) => {
  const base = await startServer(t);
  const signupForm = await getCsrf(base, '/signup');
  const crossSite = await postForm(
    base,
    '/auth/register',
    signupForm.token,
    signupForm.cookies,
    { email: 'player@example.com', password: 'a-long-test-password' },
    { fetchSite: 'cross-site' },
  );
  assert.equal(crossSite.headers.get('location'), '/signup?status=csrf-error');

  const weakPassword = await postForm(base, '/auth/register', signupForm.token, signupForm.cookies, {
    email: 'player@example.com',
    password: 'short',
  });
  assert.equal(weakPassword.headers.get('location'), '/signup?status=invalid');

  const invalidCsrf = await postForm(base, '/auth/register', 'wrong-token', signupForm.cookies, {
    email: 'player@example.com',
    password: 'a-long-test-password',
  });
  assert.equal(invalidCsrf.headers.get('location'), '/signup?status=csrf-error');
});

test('accepts same-host HTTPS origins when a local proxy forwards HTTP to the app', async (t) => {
  const base = await startServer(t, { secureCookies: true });
  const signupForm = await getCsrf(base, '/signup');
  const forwardedOrigin = `https://${new URL(base).host}`;

  const registration = await postForm(
    base,
    '/auth/register',
    signupForm.token,
    signupForm.cookies,
    { email: 'player@example.com', password: 'a-long-test-password' },
    { origin: forwardedOrigin },
  );
  assert.equal(registration.status, 303);
  assert.equal(registration.headers.get('location'), '/login?status=registered');
});

test('serves the game library and its frontend assets from /games/', async (t) => {
  const base = await startServer(t);
  const page = await fetch(`${base}/games/`);
  assert.equal(page.status, 200);
  const gameLibrary = await page.text();
  assert.match(gameLibrary, /Game Library/);
  assert.match(gameLibrary, /Eaglercraft 26\.3/);
  assert.match(gameLibrary, /Play Geometry Dash/);
  assert.match(gameLibrary, /id="open-geometry-dash"/);
  assert.match(gameLibrary, /data-filter="sandbox"/);

  const stylesheet = await fetch(`${base}/games/style.css`);
  assert.equal(stylesheet.status, 200);
  const styles = await stylesheet.text();
  assert.match(styles, /background-color:\s*rgb\(87,\s*127,\s*129\)/);
  assert.match(styles, /border:\s*2px solid #ffffff/);

  const script = await fetch(`${base}/games/games.js`);
  assert.equal(script.status, 200);
  const gameLibraryScript = await script.text();
  assert.match(gameLibraryScript, /function updateLibrary/);
  assert.match(gameLibraryScript, /Howler\.volume/);
  assert.match(gameLibraryScript, /requestFullscreen/);
  assert.match(gameLibraryScript, /openGame\('Geometry Dash', '\/games\/geometry-dash\.html\?sw=0'/);

  const eaglercraftPage = await fetch(`${base}/games/eaglercraft-26.3.html`, {
    headers: { range: 'bytes=0-512' },
  });
  assert.equal(eaglercraftPage.status, 206);
  assert.match(
    eaglercraftPage.headers.get('content-security-policy'),
    /'wasm-unsafe-eval'.*connect-src 'self' https: ws: wss:/,
  );
  assert.match(await eaglercraftPage.text(), /id="eag-inline-decoder"/);

  const geometryDashPage = await fetch(`${base}/games/geometry-dash.html`, {
    headers: { range: 'bytes=0-768' },
  });
  assert.equal(geometryDashPage.status, 206);
  assert.match(
    geometryDashPage.headers.get('content-security-policy'),
    /'wasm-unsafe-eval'.*connect-src 'self' data: https: ws: wss:/,
  );
  assert.match(await geometryDashPage.text(), /<base href="https:\/\/cdn\.jsdelivr\.net/);

  const run3Page = await fetch(`${base}/games/run3/`);
  assert.equal(run3Page.status, 200);
  assert.match(run3Page.headers.get('content-security-policy'), /'unsafe-eval'/);
  const run3Html = await run3Page.text();
  assert.match(run3Html, /Run3\.js/);
  assert.doesNotMatch(run3Html, /googletagmanager|cdn\.jsdelivr\.net/);
});
