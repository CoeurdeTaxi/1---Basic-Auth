const Database = require('better-sqlite3');

const db = new Database('database.db');

db.pragma('foreign_keys = ON');

db.prepare(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    role TEXT NOT NULL DEFAULT 'USER',
    two_factor_secret TEXT,
    two_factor_enabled INTEGER NOT NULL DEFAULT 0
  )
`).run();

const userColumns = db
  .prepare('PRAGMA table_info(users)')
  .all()
  .map(column => column.name);

if (!userColumns.includes('two_factor_secret')) {
  db.prepare('ALTER TABLE users ADD COLUMN two_factor_secret TEXT').run();
}

if (!userColumns.includes('role')) {
  db.prepare("ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'USER'").run();
}

if (!userColumns.includes('two_factor_enabled')) {
  db.prepare(
    'ALTER TABLE users ADD COLUMN two_factor_enabled INTEGER NOT NULL DEFAULT 0'
  ).run();
}

const firstUser = db
  .prepare('SELECT id FROM users ORDER BY id LIMIT 1')
  .get();
const adminUser = db
  .prepare("SELECT id FROM users WHERE role = 'ADMIN' LIMIT 1")
  .get();

if (firstUser && !adminUser) {
  db.prepare("UPDATE users SET role = 'ADMIN' WHERE id = ?").run(firstUser.id);
}

db.prepare(`
  CREATE TABLE IF NOT EXISTS refresh_tokens (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    token TEXT UNIQUE NOT NULL,
    user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`).run();

db.prepare(`
  CREATE TABLE IF NOT EXISTS used_refresh_tokens (
    token TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL,
    expires_at TEXT NOT NULL,
    used_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`).run();

db.prepare(`
  CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    content TEXT NOT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`).run();

module.exports = db;
