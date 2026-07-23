const require2FA = (req, res, next) => {
  if (req.user && req.user.is2FAVerified === true) {
    return next();
  }

  return res.status(403).json({ error: 'Validation 2FA requise.' });
};

module.exports = require2FA;
