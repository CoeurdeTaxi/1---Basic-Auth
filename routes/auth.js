const express = require('express');
const bcrypt = require('bcrypt');
const path = require('path');
const db = require('../config/db');
const {
  clearAuthCookies,
  getCookieValue,
  setFirstFactorCookie
} = require('../utils/tokens');

const router = express.Router();

const revokeRefreshToken = req => {
  const refreshToken = getCookieValue(req, 'refreshToken');

  if (refreshToken) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken);
  }
};

router.get('/login', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'login.html'));
});

router.get('/oauth-error', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'views', 'oauth-error.html'));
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

  revokeRefreshToken(req);
  clearAuthCookies(res);

  if (user.two_factor_enabled !== 1 || !user.two_factor_secret) {
    setFirstFactorCookie(res, user, 'setup-2fa');

    return res.status(403).json({
      requires2FASetup: true,
      error: 'Acces refuse. La double authentification est obligatoire.',
      username: user.username
    });
  }

  setFirstFactorCookie(res, user, 'login-2fa');

  return res.json({
    requires2FA: true,
    message: 'Etape 1 validee. Veuillez fournir votre code a 6 chiffres.',
    username: user.username
  });
});

router.get('/logout', (req, res) => {
  revokeRefreshToken(req);
  clearAuthCookies(res);
  return res.redirect('/auth/login');
});

router.post('/logout', (req, res) => {
  revokeRefreshToken(req);
  clearAuthCookies(res);
  return res.json({ message: 'Deconnexion reussie.' });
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
