const express = require('express');
const crypto = require('crypto');
const { authenticator } = require('@otplib/preset-v11');
const db = require('../config/db');
const {
  REFRESH_TOKEN_MAX_AGE,
  clearAuthCookies,
  getCookieValue,
  setAccessTokenCookie,
  setRefreshTokenCookie,
  verifyFirstFactorToken
} = require('../utils/tokens');

const router = express.Router();
const totpCodeRegex = /^\d{6}$/;

const normalizeTotpCode = code => (
  typeof code === 'string'
    ? code.trim().replace(/\s/g, '')
    : ''
);

router.post('/api/verify-2fa', (req, res) => {
  const code = normalizeTotpCode(req.body && req.body.code);

  if (!totpCodeRegex.test(code)) {
    return res.status(400).json({ error: 'Code 2FA a 6 chiffres requis.' });
  }

  const firstFactorToken = getCookieValue(req, 'firstFactorToken');

  if (!firstFactorToken) {
    return res.status(401).json({ error: 'Premiere etape de connexion requise.' });
  }

  let firstFactor;

  try {
    firstFactor = verifyFirstFactorToken(firstFactorToken);
  } catch (err) {
    return res.status(401).json({ error: 'Premiere etape de connexion expiree.' });
  }

  if (firstFactor.purpose !== 'login-2fa') {
    return res.status(401).json({ error: 'Premiere etape de connexion invalide.' });
  }

  const username = typeof req.body.username === 'string'
    ? req.body.username.trim()
    : firstFactor.username;

  if (username !== firstFactor.username) {
    return res.status(401).json({ error: 'Utilisateur invalide.' });
  }

  const user = db
    .prepare(
      'SELECT id, username, role, two_factor_secret, two_factor_enabled FROM users WHERE id = ?'
    )
    .get(firstFactor.id);

  if (!user || user.two_factor_enabled !== 1 || !user.two_factor_secret) {
    return res.status(401).json({ error: '2FA non activee.' });
  }

  const isValid = authenticator.check(code, user.two_factor_secret);

  if (!isValid) {
    return res.status(401).json({ error: 'Code 2FA invalide ou expire' });
  }

  const refreshToken = crypto.randomBytes(40).toString('hex');
  const expiresAt = new Date(Date.now() + REFRESH_TOKEN_MAX_AGE).toISOString();

  db.prepare(
    'INSERT INTO refresh_tokens (token, user_id, expires_at) VALUES (?, ?, ?)'
  ).run(refreshToken, user.id, expiresAt);

  clearAuthCookies(res);
  setAccessTokenCookie(res, user);
  setRefreshTokenCookie(res, refreshToken);

  return res.json({
    success: true,
    message: 'Authentification double facteur reussie !'
  });
});

module.exports = router;
