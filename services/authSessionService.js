const crypto = require('crypto');
const db = require('../config/db');
const {
  REFRESH_TOKEN_MAX_AGE,
  clearAuthCookies,
  getCookieValue,
  setAccessTokenCookie,
  setRefreshTokenCookie
} = require('../utils/tokens');

const revokeRefreshTokenFromRequest = req => {
  const refreshToken = getCookieValue(req, 'refreshToken');

  if (refreshToken) {
    db.prepare('DELETE FROM refresh_tokens WHERE token = ?').run(refreshToken);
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

  return refreshToken;
};

module.exports = {
  issueAuthCookies,
  revokeRefreshTokenFromRequest
};
