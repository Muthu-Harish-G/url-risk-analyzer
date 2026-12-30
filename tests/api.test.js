import assert from 'node:assert/strict';
import { once } from 'node:events';
import { after, before, test } from 'node:test';
import { analyzeUrl, validateUrl } from '../server/analyzer.js';
import { createApp } from '../server/app.js';
import { createDatabase } from '../server/db.js';

let db;
let server;
let baseUrl;

before(async () => {
  db = await createDatabase(null);
  const app = createApp({ db, distDir: null });
  server = app.listen(0);
  await once(server, 'listening');
  baseUrl = `http://127.0.0.1:${server.address().port}`;
});

after(async () => {
  await new Promise((resolve) => {
    server.close(resolve);
    server.closeAllConnections?.();
  });
  await db.close();
});

function cookieFrom(response) {
  const values = response.headers.getSetCookie?.() ?? [response.headers.get('set-cookie')];
  const raw = values.filter(Boolean)[0];
  return raw ? raw.split(';')[0] : '';
}

async function request(path, { method = 'GET', body, cookie } = {}) {
  const headers = {};
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  if (cookie) headers.Cookie = cookie;

  const response = await fetch(`${baseUrl}${path}`, {
    method,
    headers,
    body: body !== undefined ? JSON.stringify(body) : undefined,
  });
  const text = await response.text();
  let data = null;
  try {
    data = text ? JSON.parse(text) : null;
  } catch {
    data = text;
  }
  return { response, data, cookie: cookieFrom(response) };
}

async function register(email, password = 'password123') {
  return request('/api/auth/register', { method: 'POST', body: { email, password } });
}

test('analyzer flags a high-risk phishing-style URL', () => {
  const result = analyzeUrl('http://paypal-secure-login.xyz/verify-account?next=https://example.com');
  assert.equal(result.riskLevel, 'High');
  assert.ok(result.riskScore >= 60);
  assert.ok(result.signals.some((signal) => signal.code === 'suspicious-tld'));
  assert.ok(result.signals.some((signal) => signal.code === 'http'));
  assert.ok(result.recommendations.length > 0);
});

test('analyzer gives a clean HTTPS URL a low score', () => {
  const result = analyzeUrl('https://example.com/about');
  assert.equal(result.riskScore, 0);
  assert.equal(result.riskLevel, 'Low');
  assert.equal(result.signals.length, 0);
  assert.equal(result.recommendations.length, 1);
});

test('validateUrl rejects malformed and unsupported URLs', () => {
  assert.ok(validateUrl('not a url').error);
  assert.ok(validateUrl('ftp://example.com').error);
  assert.ok(validateUrl('javascript:alert(1)').error);
  assert.ok(validateUrl('').error);
  assert.ok(validateUrl(null).error);
  assert.equal(validateUrl('https://example.com').url, 'https://example.com/');
});

test('register, analyze, view history, logout, and log back in', async () => {
  const email = `flow-${Date.now()}@example.com`;
  const registered = await register(email);
  assert.equal(registered.response.status, 201);
  assert.equal(registered.data.user.email, email);
  assert.ok(registered.cookie.startsWith('sid='));

  const me = await request('/api/auth/me', { cookie: registered.cookie });
  assert.equal(me.response.status, 200);
  assert.equal(me.data.user.email, email);

  const invalid = await request('/api/analyze', {
    method: 'POST',
    cookie: registered.cookie,
    body: { url: 'ftp://example.com' },
  });
  assert.equal(invalid.response.status, 400);

  const analyzed = await request('/api/analyze', {
    method: 'POST',
    cookie: registered.cookie,
    body: { url: 'http://paypal-secure-login.xyz/verify-account' },
  });
  assert.equal(analyzed.response.status, 201);
  assert.equal(analyzed.data.scan.riskLevel, 'High');
  assert.ok(analyzed.data.scan.id);

  const history = await request('/api/history', { cookie: registered.cookie });
  assert.equal(history.response.status, 200);
  assert.equal(history.data.scans.length, 1);
  assert.equal(history.data.scans[0].url, analyzed.data.scan.url);

  const loggedOut = await request('/api/auth/logout', { method: 'POST', cookie: registered.cookie });
  assert.equal(loggedOut.response.status, 204);

  const meAfterLogout = await request('/api/auth/me', { cookie: registered.cookie });
  assert.equal(meAfterLogout.response.status, 401);

  const loggedIn = await request('/api/auth/login', {
    method: 'POST',
    body: { email, password: 'password123' },
  });
  assert.equal(loggedIn.response.status, 200);

  const historyAfterLogin = await request('/api/history', { cookie: loggedIn.cookie });
  assert.equal(historyAfterLogin.response.status, 200);
  assert.equal(historyAfterLogin.data.scans.length, 1);
});

test('scan history is isolated per authenticated user', async () => {
  const first = await register(`first-${Date.now()}@example.com`);
  const second = await register(`second-${Date.now()}@example.com`);

  await request('/api/analyze', {
    method: 'POST',
    cookie: first.cookie,
    body: { url: 'https://example.com/first-user-scan' },
  });

  const firstHistory = await request('/api/history', { cookie: first.cookie });
  const secondHistory = await request('/api/history', { cookie: second.cookie });

  assert.equal(firstHistory.data.scans.length, 1);
  assert.equal(secondHistory.data.scans.length, 0);
});

test('rejects duplicate accounts, weak passwords, and wrong credentials', async () => {
  const email = `validation-${Date.now()}@example.com`;
  const first = await register(email);
  assert.equal(first.response.status, 201);

  const duplicate = await register(email);
  assert.equal(duplicate.response.status, 409);

  const weak = await register(`weak-${Date.now()}@example.com`, 'short');
  assert.equal(weak.response.status, 400);

  const wrong = await request('/api/auth/login', {
    method: 'POST',
    body: { email, password: 'wrong-password' },
  });
  assert.equal(wrong.response.status, 401);
});

test('protects analyze and history routes from anonymous requests', async () => {
  const analyze = await request('/api/analyze', {
    method: 'POST',
    body: { url: 'https://example.com' },
  });
  assert.equal(analyze.response.status, 401);

  const history = await request('/api/history');
  assert.equal(history.response.status, 401);
});
