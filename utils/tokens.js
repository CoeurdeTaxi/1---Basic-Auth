const jwt = require('jsonwebtoken');

const ACCESS_TOKEN_MAX_AGE = 15000;
const REFRESH_TOKEN_MAX_AGE = 7 * 24 * 60 * 60 * 1000;
const COOKIE_OPTIONS = {
  path: '/',
  httpOnly: true,
  sameSite: 'strict'
};

const createAccessToken = user => jwt.sign(
  {
    id: user.id,
    username: user.username,
    is2FAVerified: Boolean(user.is2FAVerified)
  },
  process.env.JWT_SECRET,
  { expiresIn: '15s' }
);

const getCookieValue = (req, name) => {
  const cookieHeader = req.headers.cookie;

  if (!cookieHeader) {
    return null;
  }

  const cookie = cookieHeader
    .split(';')
    .find(part => part.trim().startsWith(`${name}=`));

  if (!cookie) {
    return null;
  }

  return cookie.trim().slice(name.length + 1);
};

const setAccessTokenCookie = (res, user, is2FAVerified = false) => {
  const token = createAccessToken({
    ...user,
    is2FAVerified
  });

  res.cookie('token', token, {
    ...COOKIE_OPTIONS,
    maxAge: ACCESS_TOKEN_MAX_AGE
  });

  return token;
};

const setRefreshTokenCookie = (res, refreshToken) => {
  res.cookie('refreshToken', refreshToken, {
    ...COOKIE_OPTIONS,
    maxAge: REFRESH_TOKEN_MAX_AGE
  });
};

const clearAuthCookies = res => {
  res.clearCookie('token', COOKIE_OPTIONS);
  res.clearCookie('refreshToken', COOKIE_OPTIONS);
};

const verifyAccessToken = token => jwt.verify(token, process.env.JWT_SECRET);

module.exports = {
  ACCESS_TOKEN_MAX_AGE,
  REFRESH_TOKEN_MAX_AGE,
  clearAuthCookies,
  getCookieValue,
  setAccessTokenCookie,
  setRefreshTokenCookie,
  verifyAccessToken
};
