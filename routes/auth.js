const express = require('express');
const bcrypt = require('bcrypt');
const path = require('path');
const db = require('../config/db');
const logConnexion = require('../config/audit');

const router = express.Router();

const getRequestFingerprint = req => ({
  ip: req.ip,
  userAgent: req.headers['user-agent'] || ''
});

router.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'login.html'));
});

router.post('/login', async (req, res, next) => {
  const { username, password } = req.body;
  const trimmedUsername = typeof username === 'string' ? username.trim() : '';

  const user = db
    .prepare('SELECT * FROM users WHERE username = ?')
    .get(trimmedUsername);

  if (!user || typeof password !== 'string') {
    return res.status(401).send('Identifiants invalides');
  }

  const passwordMatches = await bcrypt.compare(password, user.password_hash);

  if (!passwordMatches) {
    return res.status(401).send('Identifiants invalides');
  }

  return req.session.regenerate((err) => {
    if (err) {
      return next(err);
    }

    req.session.user = {
      id: user.id,
      username: user.username,
      role: user.role
    };
    req.session.fingerprint = getRequestFingerprint(req);
    logConnexion(user.username, 'LOGIN', req);

    return req.session.save((saveErr) => {
      if (saveErr) {
        return next(saveErr);
      }

      return res.redirect('/bat-computer');
    });
  });
});

router.get('/logout', (req, res, next) => {
  const user = req.session && req.session.user;

  if (user) {
    logConnexion(user.username, 'LOGOUT', req);
  }

  const redirectToLogin = () => {
    res.clearCookie('bat_identity', {
      path: '/',
      httpOnly: true,
      sameSite: 'strict'
    });

    return res.redirect('/auth/login');
  };

  if (!req.session) {
    return redirectToLogin();
  }

  return req.session.destroy((err) => {
    if (err) {
      return next(err);
    }

    return redirectToLogin();
  });
});

router.post('/register', async (req, res) => {
  const { username, password } = req.body;
  const trimmedUsername = typeof username === 'string' ? username.trim() : '';

  if (!trimmedUsername) {
    return res.status(400).send("Le nom d'utilisateur est obligatoire.");
  }

  if (/\s/.test(trimmedUsername)) {
    return res.status(400).send("Le nom d'utilisateur ne doit pas contenir d'espaces.");
  }

  if (typeof password !== 'string' || password.length < 8) {
    return res.status(400).send('Le mot de passe doit contenir au moins 8 caracteres.');
  }

  const hash = await bcrypt.hash(password, 10);
  const usersCount = db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
  const role = usersCount === 0 ? 'ADMIN' : 'USER';

  try {
    const insert = db.prepare(
      'INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)'
    );
    insert.run(trimmedUsername, hash, role);
    res.status(201).send('Utilisateur cree avec succes !');
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).send("Erreur : l'utilisateur existe deja.");
    }

    return res.status(500).send("Erreur lors de l'inscription.");
  }
});

module.exports = router;
