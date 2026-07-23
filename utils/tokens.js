const jwt = require('jsonwebtoken');
const { getUserScopes } = require('./scopes');

const ACCESS_TOKEN_MAX_AGE = 15 * 60 * 1000;
const BAT_AUTH_ACCESS_TOKEN_MAX_AGE = 15 * 60 * 1000;
const FIRST_FACTOR_TOKEN_MAX_AGE = 5 * 60 * 1000;
const REFRESH_TOKEN_MAX_AGE = 7 * 24 * 60 * 60 * 1000;
const COOKIE_OPTIONS = {
  path: '/',
  httpOnly: true,
  sameSite: 'strict',
  secure: process.env.NODE_ENV === 'production'
};

const createAccessToken = user => jwt.sign(
  {
    id: user.id,
    username: user.username,
    displayName: user.display_name || user.displayName || user.username,
    role: user.role || 'USER',
    scopes: getUserScopes(user)
  },
  process.env.JWT_SECRET,
  { expiresIn: '15m' }
);

const createFirstFactorToken = (user, purpose) => jwt.sign(
  {
    id: user.id,
    username: user.username,
    purpose
  },
  process.env.JWT_SECRET,
  { expiresIn: '5m' }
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

const setAccessTokenCookie = (res, user) => {
  const token = createAccessToken(user);

  res.cookie('token', token, {
    ...COOKIE_OPTIONS,
    maxAge: ACCESS_TOKEN_MAX_AGE
  });

  return token;
};

const setFirstFactorCookie = (res, user, purpose) => {
  const token = createFirstFactorToken(user, purpose);

  res.cookie('firstFactorToken', token, {
    ...COOKIE_OPTIONS,
    maxAge: FIRST_FACTOR_TOKEN_MAX_AGE
  });

  return token;
};

const setRefreshTokenCookie = (res, refreshToken) => {
  res.cookie('refreshToken', refreshToken, {
    ...COOKIE_OPTIONS,
    maxAge: REFRESH_TOKEN_MAX_AGE
  });
};

const setBatAuthAccessTokenCookie = (res, accessToken) => {
  res.cookie('batAuthAccessToken', accessToken, {
    ...COOKIE_OPTIONS,
    maxAge: BAT_AUTH_ACCESS_TOKEN_MAX_AGE
  });
};

const clearAuthCookies = res => {
  res.clearCookie('token', COOKIE_OPTIONS);
  res.clearCookie('refreshToken', COOKIE_OPTIONS);
  res.clearCookie('firstFactorToken', COOKIE_OPTIONS);
  res.clearCookie('batAuthAccessToken', COOKIE_OPTIONS);
};

const verifyAccessToken = token => jwt.verify(token, process.env.JWT_SECRET);
const verifyFirstFactorToken = token => jwt.verify(token, process.env.JWT_SECRET);

module.exports = {
  ACCESS_TOKEN_MAX_AGE,
  BAT_AUTH_ACCESS_TOKEN_MAX_AGE,
  FIRST_FACTOR_TOKEN_MAX_AGE,
  REFRESH_TOKEN_MAX_AGE,
  clearAuthCookies,
  getCookieValue,
  setAccessTokenCookie,
  setBatAuthAccessTokenCookie,
  setFirstFactorCookie,
  setRefreshTokenCookie,
  verifyAccessToken,
  verifyFirstFactorToken
};
