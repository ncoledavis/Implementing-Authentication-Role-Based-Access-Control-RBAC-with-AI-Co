const { DatabaseSync } = require('node:sqlite');
const db = new DatabaseSync(process.env.DB_FILE || (process.env.VERCEL ? '/tmp/app.db' : 'app.db'));
db.exec(`CREATE TABLE IF NOT EXISTS users(
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  email TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL DEFAULT 'User' CHECK(role IN ('User','Admin')),
  created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP)`);
module.exports = db;
