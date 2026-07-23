const bcrypt = require('bcrypt');
const db = require('./db');

const sendAuthRequired = (res, message) => {
  res.setHeader('WWW-Authenticate', 'Basic realm="Administration"');
  return res.status(401).send(message);
};

const checkAuth = async (req, res, next) => {
  const authHeader = req.headers.authorization;

  if (!authHeader || !authHeader.startsWith('Basic ')) {
    return sendAuthRequired(res, 'Authentification requise');
  }

  const base64 = authHeader.split(' ')[1];
  const decodedCredentials = Buffer.from(base64, 'base64').toString();
  const separatorIndex = decodedCredentials.indexOf(':');

  if (separatorIndex === -1) {
    return sendAuthRequired(res, 'Identifiants invalides');
  }

  const username = decodedCredentials.slice(0, separatorIndex);
  const password = decodedCredentials.slice(separatorIndex + 1);

  const user = db
    .prepare('SELECT * FROM users WHERE username = ?')
    .get(username);

  if (user && (await bcrypt.compare(password, user.password_hash))) {
    if (user.role !== 'ADMIN') {
      return res.status(403).send('Acces refuse');
    }

    req.user = user;
    db.prepare(
      'INSERT INTO logs (username, path, method) VALUES (?, ?, ?)'
    ).run(user.username, req.path, req.method);
    next();
  } else {
    return sendAuthRequired(res, 'Identifiants invalides');
  }
};

module.exports = checkAuth;

