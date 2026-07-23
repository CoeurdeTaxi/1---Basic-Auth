const db = require('./db');

const logConnexion = (username, action, req) => {
  db.prepare(`
    INSERT INTO connexions_audit (username, action, ip_address, user_agent)
    VALUES (?, ?, ?, ?)
  `).run(
    username,
    action,
    req.ip || '',
    req.headers['user-agent'] || ''
  );
};

module.exports = logConnexion;
