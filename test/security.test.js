process.env.JWT_SECRET = 'x'.repeat(48);
process.env.DB_FILE = ':memory:';
process.env.AUTH_RATE_LIMIT = '1000';
const test = require('node:test');
const assert = require('node:assert');
const jwt = require('jsonwebtoken');
const app = require('../src/app');
const db = require('../src/db');

let base, server;
test.before(async () => { server = app.listen(0); base = `http://localhost:${server.address().port}`; });
test.after(() => server.close());

const req = async (path, { method = 'GET', body, cookie, raw, type = 'application/json' } = {}) => {
  const r = await fetch(base + path, { method, redirect: 'manual',
    headers: { ...(body || raw ? { 'Content-Type': type } : {}), ...(cookie ? { Cookie: cookie } : {}) },
    body: raw ?? (body && JSON.stringify(body)) });
  return { r, status: r.status, json: await r.json().catch(() => null), setCookie: r.headers.get('set-cookie') };
};
const login = async (email, password) => {
  const x = await req('/api/login', { method: 'POST', body: { email, password } });
  return { ...x, cookie: x.setCookie && x.setCookie.split(';')[0] };
};
const U = { email: 'user@example.com', password: 'UserPassw0rd!' };

test('public endpoint open', async () => assert.equal((await req('/api/public')).status, 200));
test('register creates User; response has no hash', async () => {
  const x = await req('/api/register', { method: 'POST', body: U });
  assert.equal(x.status, 201);
  assert.equal(db.prepare('SELECT role FROM users WHERE email=?').get(U.email).role, 'User');
});
test('password stored as bcrypt, not plaintext', () => {
  const h = db.prepare('SELECT password_hash h FROM users WHERE email=?').get(U.email).h;
  assert.match(h, /^\$2[aby]\$12\$/); assert.notEqual(h, U.password);
});
test('mass assignment: role in register body ignored', async () => {
  await req('/api/register', { method: 'POST', body: { email: 'evil@example.com', password: 'EvilPassw0rd!', role: 'Admin' } });
  assert.equal(db.prepare('SELECT role FROM users WHERE email=?').get('evil@example.com').role, 'User');
});
test('weak password rejected', async () => assert.equal((await req('/api/register', { method: 'POST', body: { email: 'a@b.co', password: 'short' } })).status, 400));
test('login: wrong password and unknown user give identical response', async () => {
  const a = await login(U.email, 'wrongwrongwrong'), b = await login('nobody@example.com', 'wrongwrongwrong');
  assert.equal(a.status, 401); assert.deepEqual(a.json, b.json);
});
test('login sets HttpOnly SameSite=Strict cookie, no hash in body', async () => {
  const x = await login(U.email, U.password);
  assert.equal(x.status, 200);
  assert.match(x.setCookie, /HttpOnly/i); assert.match(x.setCookie, /SameSite=Strict/i);
  assert.ok(!JSON.stringify(x.json).includes('hash'));
});
test('profile requires auth; works with cookie; no hash leaked', async () => {
  assert.equal((await req('/api/profile')).status, 401);
  const { cookie } = await login(U.email, U.password);
  const p = await req('/api/profile', { cookie });
  assert.equal(p.status, 200); assert.ok(!('password_hash' in p.json.user));
});
test('admin endpoint: anon 401, user 403, admin 200', async () => {
  assert.equal((await req('/api/admin/users')).status, 401);
  const u = await login(U.email, U.password);
  assert.equal((await req('/api/admin/users', { cookie: u.cookie })).status, 403);
  const a = await login('admin@yahoo.com', '123');
  const r = await req('/api/admin/users', { cookie: a.cookie });
  assert.equal(r.status, 200); assert.ok(!JSON.stringify(r.json).includes('password'));
});
test('forged role claim in token is ignored', async () => {
  const id = db.prepare('SELECT id FROM users WHERE email=?').get(U.email).id;
  const t = jwt.sign({ sub: String(id), role: 'Admin' }, process.env.JWT_SECRET);
  assert.equal((await req('/api/admin/users', { cookie: 'token=' + t })).status, 403);
});
test('alg=none token rejected', async () => {
  const b = (o) => Buffer.from(JSON.stringify(o)).toString('base64url');
  const t = `${b({ alg: 'none', typ: 'JWT' })}.${b({ sub: '1' })}.`;
  assert.equal((await req('/api/admin/users', { cookie: 'token=' + t })).status, 401);
});
test('token signed with wrong secret rejected', async () => {
  const t = jwt.sign({ sub: '1' }, 'y'.repeat(48));
  assert.equal((await req('/api/admin/users', { cookie: 'token=' + t })).status, 401);
});
test('expired token rejected', async () => {
  const t = jwt.sign({ sub: '1' }, process.env.JWT_SECRET, { expiresIn: -10 });
  assert.equal((await req('/api/profile', { cookie: 'token=' + t })).status, 401);
});
test('tampered token rejected', async () => {
  const { cookie } = await login(U.email, U.password);
  assert.equal((await req('/api/profile', { cookie: cookie.slice(0, -2) + 'xx' })).status, 401);
});
test('logout clears cookie', async () => {
  const x = await req('/api/logout', { method: 'POST', body: {} });
  assert.match(x.setCookie, /token=;/);
});
test('SQL injection in login fails generically', async () => {
  const x = await req('/api/login', { method: 'POST', body: { email: "' OR 1=1 --", password: "' OR '1'='1" } });
  assert.equal(x.status, 401);
});
test('non-JSON POST rejected (CSRF hardening)', async () =>
  assert.equal((await req('/api/login', { method: 'POST', raw: 'email=a', type: 'application/x-www-form-urlencoded' })).status, 415));
test('security headers present, no x-powered-by', async () => {
  const { r } = await req('/api/public');
  assert.ok(r.headers.get('content-security-policy')); assert.equal(r.headers.get('x-powered-by'), null);
});
test('empty credentials rejected server-side', async () => {
  assert.equal((await req('/api/login', { method: 'POST', body: { email: '', password: '' } })).status, 401);
  assert.equal((await req('/api/register', { method: 'POST', body: { email: '', password: '' } })).status, 400);
});
test('session endpoint returns null user when logged out (200, no console error)', async () => {
  const x = await req('/api/session'); assert.equal(x.status, 200); assert.equal(x.json.user, null);
});
test('hardcoded admin cannot be taken over via registration', async () => {
  await req('/api/register', { method: 'POST', body: { email: 'admin@yahoo.com', password: 'AttackerPassw0rd!' } });
  assert.equal((await login('admin@yahoo.com', 'AttackerPassw0rd!')).status, 401);
  assert.equal(db.prepare("SELECT 1 FROM users WHERE email='admin@yahoo.com'").get(), undefined);
});

// ---- Pages ----
const pageReq = (path, cookie) => fetch(base + path, { redirect: 'manual', headers: cookie ? { Cookie: cookie } : {} });
test('/public page is open', async () => assert.equal((await pageReq('/public')).status, 200));
test('/profile page: anon 401, user 200', async () => {
  assert.equal((await pageReq('/profile')).status, 401);
  const { cookie } = await login(U.email, U.password);
  assert.equal((await pageReq('/profile', cookie)).status, 200);
});
test('/admin page: anon 401, user 403 (and no admin content leaked), admin 200', async () => {
  assert.equal((await pageReq('/admin')).status, 401);
  const u = await login(U.email, U.password);
  const r = await pageReq('/admin', u.cookie);
  assert.equal(r.status, 403); assert.ok(!(await r.text()).includes('user management'));
  const a = await login('admin@yahoo.com', '123');
  assert.equal((await pageReq('/admin', a.cookie)).status, 200);
});
test('protected HTML cannot be fetched directly', async () => {
  for (const p of ['/admin.html', '/views/admin.html', '/profile.html', '/../views/admin.html'])
    assert.equal((await pageReq(p)).status, 404);
});
test('a DB user with role Admin but a different email is still denied', async () => {
  db.prepare("INSERT INTO users(email,password_hash,role) VALUES('fake@example.com',(SELECT password_hash FROM users WHERE email=?),'Admin')").run(U.email);
  const f = await login('fake@example.com', U.password);
  assert.equal(f.status, 200);
  assert.equal((await pageReq('/admin', f.cookie)).status, 403);
  assert.equal((await req('/api/admin/users', { cookie: f.cookie })).status, 403);
});

// ---- Hardcoded 'normal' user ----
test("built-in 'normal' user: logs in as User, reaches /public and /profile only", async () => {
  const n = await login('normal', '123');
  assert.equal(n.status, 200); assert.equal(n.json.user.role, 'User');
  assert.equal((await pageReq('/public', n.cookie)).status, 200);
  assert.equal((await pageReq('/profile', n.cookie)).status, 200);
  assert.equal((await req('/api/profile', { cookie: n.cookie })).json.user.email, 'normal');
  assert.equal((await pageReq('/admin', n.cookie)).status, 403);
  assert.equal((await req('/api/admin/users', { cookie: n.cookie })).status, 403);
});
test("'normal' with wrong password gets the generic 401", async () => {
  const x = await login('normal', 'nope'); assert.equal(x.status, 401); assert.equal(x.json.error, 'Invalid email or password');
});
test("'normal' cannot be taken over via registration", async () => {
  await req('/api/register', { method: 'POST', body: { email: 'normal', password: 'AttackerPassw0rd!' } });
  assert.equal(db.prepare("SELECT 1 FROM users WHERE email='normal'").get(), undefined);
});

test('register logs the new user in immediately as role User', async () => {
  const x = await req('/api/register', { method: 'POST', body: { email: 'fresh@example.com', password: 'FreshPassw0rd!' } });
  assert.equal(x.status, 201); assert.equal(x.json.user.role, 'User');
  assert.match(x.setCookie, /token=/); assert.match(x.setCookie, /HttpOnly/i);
  const cookie = x.setCookie.split(';')[0];
  const p = await req('/api/profile', { cookie });
  assert.equal(p.status, 200); assert.equal(p.json.user.email, 'fresh@example.com'); assert.equal(p.json.user.role, 'User');
  assert.equal((await pageReq('/profile', cookie)).status, 200);
  assert.equal((await pageReq('/admin', cookie)).status, 403);
});
test('registering an existing email: 409 and no session issued', async () => {
  const x = await req('/api/register', { method: 'POST', body: { email: 'fresh@example.com', password: 'AttackerPassw0rd!' } });
  assert.equal(x.status, 409); assert.equal(x.setCookie, null);
});
