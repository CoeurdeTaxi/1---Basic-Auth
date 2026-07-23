const db = require('./db');

const getExpiresAt = sess => {
  const expires = sess.cookie && sess.cookie.expires;

  if (expires) {
    return new Date(expires).getTime();
  }

  return Date.now() + 1800000;
};

const createSqliteSessionStore = session => (
  class SqliteSessionStore extends session.Store {
    get(sid, callback) {
      try {
        const row = db
          .prepare('SELECT sess, expires_at FROM sessions WHERE sid = ?')
          .get(sid);

        if (!row) {
          return callback(null);
        }

        if (row.expires_at <= Date.now()) {
          db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
          return callback(null);
        }

        return callback(null, JSON.parse(row.sess));
      } catch (err) {
        return callback(err);
      }
    }

    set(sid, sess, callback) {
      try {
        db.prepare(`
          INSERT INTO sessions (sid, sess, expires_at)
          VALUES (?, ?, ?)
          ON CONFLICT(sid) DO UPDATE SET
            sess = excluded.sess,
            expires_at = excluded.expires_at
        `).run(sid, JSON.stringify(sess), getExpiresAt(sess));

        return callback(null);
      } catch (err) {
        return callback(err);
      }
    }

    destroy(sid, callback) {
      try {
        db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
        return callback(null);
      } catch (err) {
        return callback(err);
      }
    }

    touch(sid, sess, callback) {
      try {
        db.prepare('UPDATE sessions SET expires_at = ? WHERE sid = ?')
          .run(getExpiresAt(sess), sid);
        return callback(null);
      } catch (err) {
        return callback(err);
      }
    }
  }
);

module.exports = createSqliteSessionStore;
