const express = require('express');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const db = require('../config/db');
const checkJWT = require('../middlewares/authCheck');
const require2FA = require('../middlewares/twoFactorCheck');
const {
  REFRESH_TOKEN_MAX_AGE,
  clearAuthCookies,
  getCookieValue,
  setAccessTokenCookie,
  setRefreshTokenCookie
} = require('../utils/tokens');

const router = express.Router();
const strongPasswordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z\d]).{12,}$/;
const DEMO_2FA_CODE = '123456';

router.post('/refresh', (req, res) => {
  const refreshToken = getCookieValue(req, 'refreshToken');

  if (!refreshToken) {
    return res.status(401).json({ error: 'Acces refuse' });
  }

  const storedToken = db
    .prepare('SELECT * FROM refresh_tokens WHERE token = ?')
    .get(refreshToken);

  if (!storedToken) {
    const usedToken = db
      .prepare('SELECT * FROM used_refresh_tokens WHERE token = ?')
      .get(refreshToken);

    if (usedToken && new Date() <= new Date(usedToken.expires_at)) {
      db.prepare('DELETE FROM refresh_tokens WHERE user_id = ?').run(usedToken.user_id);
      clearAuthCookies(res);
      return res.status(401).json({ error: 'Rejeu detecte. Sessions revoquees.' });
    }

    return res.status(401).json({ error: 'Session expiree, reconnectez-vous' });
  }

  if (new Date() > new Date(storedToken.expires_at)) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken);
    return res.status(401).json({ error: 'Session expiree, reconnectez-vous' });
  }

  const user = db
    .prepare('SELECT id, username FROM users WHERE id = ?')
    .get(storedToken.user_id);

  if (!user) {
    return res.status(401).json({ error: 'Utilisateur introuvable' });
  }

  const nextRefreshToken = crypto.randomBytes(40).toString('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_MAX_AGE).toISOString();

  const rotateRefreshToken = db.transaction(() => {
    db.prepare(
      'INSERT OR IGNORE INTO used_refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)'
    ).run(refreshToken, storedToken.user_id, storedToken.expires_at);
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken);
    db.prepare(
      'INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)'
    ).run(nextRefreshToken, storedToken.user_id, expiresAt);
  });

  rotateRefreshToken();

  setAccessTokenCookie(res, user);
  setRefreshTokenCookie(res, nextRefreshToken);

  return res.json({ message: "Jeton d'acces rafraichi." });
});

router.post('/logout', (req, res) => {
  const refreshToken = getCookieValue(req, 'refreshToken');

  if (refreshToken) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken);
  }

  clearAuthCookies(res);

  return res.json({ message: 'Deconnexion et revocation reussies.' });
});

router.post('/verify-2fa', checkJWT, (req, res) => {
  const { code } = req.body || {};

  if (code !== DEMO_2FA_CODE) {
    return res.status(401).json({ error: 'Code 2FA invalide.' });
  }

  const token = setAccessTokenCookie(res, req.user, true);

  return res.json({
    message: 'Validation 2FA reussie.',
    token
  });
});

router.post('/change-password', checkJWT, require2FA, async (req, res) => {
  const { oldPassword, newPassword } = req.body || {};

  if (typeof oldPassword !== 'string' || typeof newPassword !== 'string') {
    return res.status(400).json({ error: 'Ancien et nouveau mots de passe requis.' });
  }

  if (!strongPasswordRegex.test(newPassword)) {
    return res.status(400).json({
      error: 'Le nouveau mot de passe doit contenir au moins 12 caracteres, une majuscule, une minuscule, un chiffre et un caractere special.'
    });
  }

  const user = db
    .prepare('SELECT * FROM users WHERE id = ?')
    .get(req.user.id);

  if (!user || !(await bcrypt.compare(oldPassword, user.password_hash))) {
    return res.status(401).json({ error: 'Ancien mot de passe invalide.' });
  }

  const passwordHash = await bcrypt.hash(newPassword, 10);

  db.prepare('UPDATE users SET password_hash = ? WHERE id = ?')
    .run(passwordHash, req.user.id);

  return res.json({ message: 'Mot de passe modifie avec succes.' });
});

module.exports = router;
