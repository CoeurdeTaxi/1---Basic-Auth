const express = require('express');
const bcrypt = require('bcrypt');
const db = require('../config/db');
const checkJWT = require('../middlewares/authCheck');
const {
  clearAuthCookies,
  getCookieValue,
  setAccessTokenCookie
} = require('../utils/tokens');

const router = express.Router();
const strongPasswordRegex = /^(?=.*[a-z])(?=.*[A-Z])(?=.*\d)(?=.*[^A-Za-z\d]).{12,}$/;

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
