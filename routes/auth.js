const express = require('express');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const jwt = require('jsonwebtoken');
const path = require('path');
const db = require('../config/db');

const router = express.Router();
const ACCESS_TOKEN_MAX_AGE = 15000;
const REFRESH_TOKEN_MAX_AGE = 7 * 24 * 60 * 60 * 1000;
const COOKIE_OPTIONS = {
  httpOnly: true,
  sameSite: 'strict'
};

const createAccessToken = user => jwt.sign(
  {
    id: user.id,
    username: user.username
  },
  process.env.JWT_SECRET,
  { expiresIn: '15s' }
);

router.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'login.html'));
});

router.post('/login', async (req, res) => {
  const { username, password } = req.body || {};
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

  const token = createAccessToken(user);
  const refreshToken = crypto.randomBytes(40).toString('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_MAX_AGE).toISOString();

  db.prepare(
    'INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)'
  ).run(refreshToken, user.id, expiresAt);

  res.cookie('token', token, {
    ...COOKIE_OPTIONS,
    maxAge: ACCESS_TOKEN_MAX_AGE
  });

  res.cookie('refreshToken', refreshToken, {
    ...COOKIE_OPTIONS,
    maxAge: REFRESH_TOKEN_MAX_AGE
  });

  return res.redirect('/bat-computer');
});

router.get('/logout', (req, res, next) => {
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

  try {
    const insert = db.prepare(
      'INSERT INTO users (username, password_hash) VALUES (?, ?)'
    );
    insert.run(trimmedUsername, hash);
    res.status(201).send('Utilisateur cree avec succes !');
  } catch (err) {
    if (err.code === 'SQLITE_CONSTRAINT_UNIQUE') {
      return res.status(409).send("Erreur : l'utilisateur existe deja.");
    }

    return res.status(500).send("Erreur lors de l'inscription.");
  }
});

module.exports = router;
