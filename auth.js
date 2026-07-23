const bcrypt = require('bcrypt');
const db = require('./db');

const failedAttempts = new Map();
const MAX_FAILED_ATTEMPTS = 3;
const LOCK_DURATION_MS = 30 * 1000;

const getAttemptKey = username => username.toLowerCase();

const sendAuthRequired = (res, message) => {
  res.setHeader('WWW-Authenticate', 'Basic realm="Administration"');
  return res.status(401).send(message);
};

const registerFailedAttempt = username => {
  const key = getAttemptKey(username);
  const currentAttempt = failedAttempts.get(key) || {
    count: 0,
    blockedUntil: 0
  };
  const nextAttempt = {
    count: currentAttempt.count + 1,
    blockedUntil: currentAttempt.blockedUntil
  };

  if (nextAttempt.count >= MAX_FAILED_ATTEMPTS) {
    nextAttempt.blockedUntil = Date.now() + LOCK_DURATION_MS;
  }

  failedAttempts.set(key, nextAttempt);
};

const isBlocked = username => {
  const attempt = failedAttempts.get(getAttemptKey(username));

  return attempt && attempt.blockedUntil > Date.now();
};

const resetAttempts = username => {
  failedAttempts.delete(getAttemptKey(username));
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

  if (isBlocked(username)) {
    return res.status(429).send('Trop de tentatives. Reessayez dans 30 secondes.');
  }

  const user = db
    .prepare('SELECT * FROM users WHERE username = ?')
    .get(username);

  if (user && (await bcrypt.compare(password, user.password_hash))) {
    resetAttempts(username);

    if (user.role !== 'ADMIN') {
      return res.status(403).send('Acces refuse');
    }

    req.user = user;
    db.prepare(
      'INSERT INTO logs (username, path, method) VALUES (?, ?, ?)'
    ).run(user.username, req.path, req.method);
    next();
  } else {
    registerFailedAttempt(username);
    return sendAuthRequired(res, 'Identifiants invalides');
  }
};

module.exports = checkAuth;

