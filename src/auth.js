const jwt = require('jsonwebtoken');
const db = require('./db');
const ADMIN = require('./admin');

const publicAdmin = () => ({ id: ADMIN.id, email: ADMIN.email, role: ADMIN.role });
function findUser(id) {
  if (id === ADMIN.id) return { ...publicAdmin(), created_at: null };
  return db.prepare('SELECT id,email,role,created_at FROM users WHERE id=?').get(id);
}

const COOKIE = 'token';
const secret = require('./secret');

function issueToken(res, user) {
  const token = jwt.sign({ sub: String(user.id) }, secret(), {
    algorithm: 'HS256', expiresIn: '30m',
  });
  res.cookie(COOKIE, token, {
    httpOnly: true, sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production', maxAge: 30 * 60 * 1000,
  });
}

// Authenticate: verify token (algorithm pinned), then reload user from DB
// so the role is never trusted from the token and deleted users lose access.
function requireAuth(req, res, next) {
  const token = req.cookies[COOKIE];
  if (!token) return res.status(401).json({ error: 'Authentication required' });
  try {
    const { sub } = jwt.verify(token, secret(), { algorithms: ['HS256'] });
    const user = findUser(Number(sub));
    if (!user) return res.status(401).json({ error: 'Authentication required' });
    req.user = user;
    next();
  } catch {
    res.status(401).json({ error: 'Authentication required' });
  }
}

// Non-blocking variant for the UI status check: returns the user or null, never errors.
function currentUser(req) {
  try {
    const { sub } = jwt.verify(req.cookies[COOKIE], secret(), { algorithms: ['HS256'] });
    const u = findUser(Number(sub));
    return u ? { id: u.id, email: u.email, role: u.role } : null;
  } catch { return null; }
}

const requireRole = (role) => (req, res, next) =>
  req.user && req.user.role === role ? next() : res.status(403).json({ error: 'Forbidden' });

module.exports = { currentUser, COOKIE, issueToken, requireAuth, requireRole };
