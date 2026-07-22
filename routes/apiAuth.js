const express = require('express');
const db = require('../config/db');
const {
  clearAuthCookies,
  getCookieValue,
  setAccessTokenCookie
} = require('../utils/tokens');

const router = express.Router();

router.post('/refresh', (req, res) => {
  const refreshToken = getCookieValue(req, 'refreshToken');

  if (!refreshToken) {
    return res.status(401).json({ error: 'Acces refuse' });
  }

  const storedToken = db
    .prepare('SELECT * FROM refresh_tokens WHERE token = ?')
    .get(refreshToken);

  if (!storedToken || new Date() > new Date(storedToken.expires_at)) {
    return res.status(401).json({ error: 'Session expiree, reconnectez-vous' });
  }

  const user = db
    .prepare('SELECT id, username FROM users WHERE id = ?')
    .get(storedToken.user_id);

  if (!user) {
    return res.status(401).json({ error: 'Utilisateur introuvable' });
  }

  setAccessTokenCookie(res, user);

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

module.exports = router;
