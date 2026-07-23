const isAdmin = (req, res, next) => {
  if (req.user && req.user.role === 'ADMIN') {
    return next();
  }

  return res.status(403).send('Acces refuse');
};

module.exports = isAdmin;
