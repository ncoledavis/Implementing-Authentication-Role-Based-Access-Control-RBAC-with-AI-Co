require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const { z } = require('zod');
const path = require('path');
const db = require('./db');
const ADMIN = require('./admin');
const NORMAL = require('./normal');
const BUILTIN = [ADMIN, NORMAL];
const { currentUser, COOKIE, issueToken, requireAuth, requireRole, requireAdminAccount } = require('./auth');

const COST = 12;
// Pre-computed hash so login takes similar time whether or not the user exists.
const DUMMY_HASH = bcrypt.hashSync('dummy-password', COST);

const app = express();
app.disable('x-powered-by');
if (process.env.VERCEL) app.set('trust proxy', 1); // correct client IP for rate limiting behind Vercel's proxy
app.use(helmet());
app.use(express.json({ limit: '10kb' }));
app.use(cookieParser());

// CSRF defense in depth (cookie is also SameSite=Strict): state-changing requests must be JSON.
app.use((req, res, next) => {
  if (['POST', 'PUT', 'PATCH', 'DELETE'].includes(req.method) && !req.is('application/json'))
    return res.status(415).json({ error: 'Content-Type must be application/json' });
  next();
});

const authLimiter = rateLimit({
  windowMs: 15 * 60 * 1000, limit: Number(process.env.AUTH_RATE_LIMIT || 20),
  standardHeaders: true, legacyHeaders: false,
  message: { error: 'Too many attempts, try again later' },
});

const creds = z.object({
  email: z.string().trim().toLowerCase().email().max(254),
  password: z.string().min(10).max(72), // bcrypt ignores bytes past 72
});

// Login only checks presence/length; password policy applies at registration, not here.
const loginCreds = z.object({
  email: z.string().trim().toLowerCase().min(1).max(254),
  password: z.string().min(1).max(72),
});

app.get('/api/public', (_req, res) => res.json({ message: 'Public endpoint: anyone can see this.' }));

app.post('/api/register', authLimiter, (req, res) => {
  const p = creds.safeParse(req.body);
  if (!p.success) return res.status(400).json({ error: 'Invalid email or password (min 10 characters)' });
  const { email, password } = p.data;
  if (BUILTIN.some((b) => b.email === email)) return res.status(409).json({ error: 'That email is already registered' });
  let id;
  try {
    // Role is NEVER taken from the request: self-registration is always 'User'.
    id = db.prepare('INSERT INTO users(email,password_hash,role) VALUES(?,?,?)')
      .run(email, bcrypt.hashSync(password, COST), 'User').lastInsertRowid;
  } catch (e) {
    if (!String(e.message).includes('UNIQUE')) throw e;
    return res.status(409).json({ error: 'That email is already registered' });
  }
  // Log the new user in immediately. Never done for an existing account (see 409 above).
  issueToken(res, { id: Number(id) });
  res.status(201).json({ user: { id: Number(id), email, role: 'User' } });
});

app.post('/api/login', authLimiter, (req, res) => {
  const p = loginCreds.safeParse(req.body);
  const fail = () => res.status(401).json({ error: 'Invalid email or password' });
  if (!p.success) return fail();
  const row = BUILTIN.find((b) => b.email === p.data.email) || db.prepare('SELECT * FROM users WHERE email=?').get(p.data.email);
  const ok = bcrypt.compareSync(p.data.password, row ? row.password_hash : DUMMY_HASH);
  if (!row || !ok) return fail();
  issueToken(res, row);
  res.json({ user: { id: row.id, email: row.email, role: row.role } });
});

app.post('/api/logout', (_req, res) => {
  res.clearCookie(COOKIE, { httpOnly: true, sameSite: 'strict', secure: process.env.NODE_ENV === 'production' });
  res.json({ message: 'Logged out' });
});

app.get('/api/session', (req, res) => res.json({ user: currentUser(req) }));
app.get('/api/profile', requireAuth, (req, res) => res.json({ user: req.user }));

app.get('/api/admin/users', requireAuth, requireAdminAccount, (_req, res) =>
  res.json({ users: [...BUILTIN.map(({ id, email, role }) => ({ id, email, role, created_at: null })),
    ...db.prepare('SELECT id,email,role,created_at FROM users ORDER BY id').all()] }));

// ---- Pages (HTML lives in /views, outside the static folder, so it can only be reached through these guards) ----
const VIEWS = path.join(__dirname, '..', 'views');
const esc = (t) => String(t).replace(/[&<>"]/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
function errorPage(res, status, title, msg) {
  res.status(status).type('html').send(`<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1"><title>${status} ${esc(title)}</title>
<link rel="stylesheet" href="/style.css"></head><body><main><section class="card err">
<p class="big">${status}</p><h2>${esc(title)}</h2><p class="hint">${esc(msg)}</p>
<a class="btn primary" href="/">Back to home</a></section></main></body></html>`);
}
const view = (file) => (_req, res) => res.sendFile(file, { root: VIEWS });
const pageAuth = (req, res, next) => {
  const u = currentUser(req);
  if (!u) return errorPage(res, 401, 'Unauthorized', 'You must be logged in to view this page.');
  req.user = u; next();
};
const pageAdmin = (req, res, next) =>
  req.user.role === 'Admin' && req.user.email === ADMIN.email
    ? next() : errorPage(res, 403, 'Forbidden', 'This page is only available to the admin account.');

app.get('/public', view('public.html'));
app.get('/profile', pageAuth, view('profile.html'));
app.get('/admin', pageAuth, pageAdmin, view('admin.html'));

app.use(express.static(path.join(__dirname, '..', 'public')));
app.use('/api', (_req, res) => res.status(404).json({ error: 'Not found' }));
app.use((_req, res) => errorPage(res, 404, 'Not found', 'That page does not exist.'));
app.use((err, _req, res, _next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON' });
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});


module.exports = app;
