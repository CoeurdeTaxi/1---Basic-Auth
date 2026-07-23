const express = require('express');
const bcrypt = require('bcrypt');
const crypto = require('crypto');
const { authenticator } = require('@otplib/preset-v11');
const qrcode = require('qrcode');
const db = require('../config/db');
const checkJWT = require('../middlewares/authCheck');
const {
  REFRESH_TOKEN_MAX_AGE,
  clearAuthCookies,
  getCookieValue,
  setAccessTokenCookie,
  setRefreshTokenCookie,
  verifyAccessToken,
  verifyFirstFactorToken
} = require('../utils/tokens');

const router = express.Router();
const strongPasswordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z\d]).{12,}$/;
const totpCodeRegex = /^\d{6}$/;

const normalizeTotpCode = code => (
  typeof code === 'string'
    ? code.trim().replace(/\s/g, '')
    : ''
);

const getEnrollmentContext = req => {
  const accessToken = getCookieValue(req, 'token');

  if (accessToken) {
    try {
      const user = verifyAccessToken(accessToken);
      return { id: user.id, source: 'access' };
    } catch (err) {
      return null;
    }
  }

  const firstFactorToken = getCookieValue(req, 'firstFactorToken');

  if (!firstFactorToken) {
    return null;
  }

  try {
    const user = verifyFirstFactorToken(firstFactorToken);

    if (user.purpose !== 'setup-2fa') {
      return null;
    }

    return { id: user.id, source: 'firstFactor' };
  } catch (err) {
    return null;
  }
};

const issueAuthCookies = (res, user) => {
  const refreshToken = crypto.randomBytes(40).toString('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_MAX_AGE).toISOString();

  db.prepare(
    'INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)'
  ).run(refreshToken, user.id, expiresAt);

  clearAuthCookies(res);
  setAccessTokenCookie(res, user);
  setRefreshTokenCookie(res, refreshToken);
};

router.post('/setup-2fa', async (req, res) => {
  const authContext = getEnrollmentContext(req);

  if (!authContext) {
    return res.status(401).json({ error: 'Premiere etape de connexion requise.' });
  }

  const user = db
    .prepare('SELECT id, username, role, two_factor_enabled FROM users WHERE id = ?')
    .get(authContext.id);

  if (!user) {
    return res.status(401).json({ error: 'Utilisateur introuvable' });
  }

  if (user.two_factor_enabled === 1) {
    return res.status(409).json({ error: 'La 2FA est deja activee.' });
  }

  try {
    const secret = authenticator.generateSecret();
    const otpauth = authenticator.keyuri(user.username, 'Batcave', secret);

    db.prepare(
      'UPDATE users SET two_factor_secret = ?, two_factor_enabled = 0 WHERE id = ?'
    ).run(secret, user.id);

    const qrCodeImage = await qrcode.toDataURL(otpauth);

    return res.json({
      qrCode: qrCodeImage,
      secret
    });
  } catch (err) {
    return res.status(500).json({ error: 'Impossible de generer la 2FA.' });
  }
});

router.post('/confirm-2fa', (req, res) => {
  const authContext = getEnrollmentContext(req);

  if (!authContext) {
    return res.status(401).json({ error: 'Premiere etape de connexion requise.' });
  }

  const code = normalizeTotpCode(req.body && req.body.code);

  if (!totpCodeRegex.test(code)) {
    return res.status(400).json({ error: 'Code 2FA a 6 chiffres requis.' });
  }

  const user = db
    .prepare('SELECT id, username, role, two_factor_secret FROM users WHERE id = ?')
    .get(authContext.id);

  if (!user || !user.two_factor_secret) {
    return res.status(400).json({ error: 'Initialisation 2FA requise.' });
  }

  const isValid = authenticator.check(code, user.two_factor_secret);

  if (!isValid) {
    return res.status(401).json({ error: 'Code incorrect. Activation avortee.' });
  }

  db.prepare('UPDATE users SET two_factor_enabled = 1 WHERE id = ?')
    .run(user.id);

  if (authContext.source === 'firstFactor') {
    issueAuthCookies(res, user);
  }

  return res.json({
    success: true,
    message: 'La 2FA est desormais activee sur votre compte.'
  });
});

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
    .prepare('SELECT id, username, role FROM users WHERE id = ?')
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

router.post('/change-password', checkJWT, async (req, res) => {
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
