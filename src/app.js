require('dotenv').config();
const express = require('express');
const helmet = require('helmet');
const cookieParser = require('cookie-parser');
const rateLimit = require('express-rate-limit');
const bcrypt = require('bcryptjs');
const { z } = require('zod');
const path = require('path');
const db = require('./db');
const { currentUser, COOKIE, issueToken, requireAuth, requireRole } = require('./auth');

if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) {
  throw new Error('JWT_SECRET must be set (>=32 chars). See .env.example');
}
const COST = 12;
// Pre-computed hash so login takes similar time whether or not the user exists.
const DUMMY_HASH = bcrypt.hashSync('dummy-password', COST);

const app = express();
app.disable('x-powered-by');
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
  try {
    // Role is NEVER taken from the request: self-registration is always 'User'.
    db.prepare('INSERT INTO users(email,password_hash,role) VALUES(?,?,?)')
      .run(email, bcrypt.hashSync(password, COST), 'User');
  } catch (e) {
    if (!String(e.message).includes('UNIQUE')) throw e;
    // Same response either way would need email verification; keep message neutral.
  }
  res.status(201).json({ message: 'If the email was available, the account has been created. Please log in.' });
});

app.post('/api/login', authLimiter, (req, res) => {
  const p = loginCreds.safeParse(req.body);
  const fail = () => res.status(401).json({ error: 'Invalid email or password' });
  if (!p.success) return fail();
  const row = db.prepare('SELECT * FROM users WHERE email=?').get(p.data.email);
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

app.get('/api/admin/users', requireAuth, requireRole('Admin'), (_req, res) =>
  res.json({ users: db.prepare('SELECT id,email,role,created_at FROM users ORDER BY id').all() }));

app.use(express.static(path.join(__dirname, '..', 'public')));
app.use('/api', (_req, res) => res.status(404).json({ error: 'Not found' }));
app.use((err, _req, res, _next) => {
  if (err.type === 'entity.parse.failed') return res.status(400).json({ error: 'Malformed JSON' });
  console.error(err);
  res.status(500).json({ error: 'Internal server error' });
});

// Built-in demo admin. Works in every environment; ADMIN_EMAIL / ADMIN_PASSWORD override the defaults.
// Re-synced on every startup so the credentials always work, even against an older database.
function seedAdmin() {
  const email = (process.env.ADMIN_EMAIL || 'admin@yahoo.com').toLowerCase();
  const hash = bcrypt.hashSync(process.env.ADMIN_PASSWORD || '123', COST);
  if (db.prepare('SELECT 1 FROM users WHERE email=?').get(email))
    db.prepare("UPDATE users SET password_hash=?, role='Admin' WHERE email=?").run(hash, email);
  else
    db.prepare('INSERT INTO users(email,password_hash,role) VALUES(?,?,?)').run(email, hash, 'Admin');
}
seedAdmin();

module.exports = app;
