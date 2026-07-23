const ADMIN_SCOPES = [
  'computers:read',
  'computers:admin',
  'batmobile:status',
  'batmobile:control',
  'armory:weapons'
];

const ALLY_SCOPES = [
  'computers:read',
  'batmobile:status'
];

const getUserScopes = user => {
  const username = typeof user.username === 'string'
    ? user.username.toLowerCase()
    : '';

  if (user.role === 'ADMIN' || username === 'batman') {
    return ADMIN_SCOPES;
  }

  return ALLY_SCOPES;
};

module.exports = {
  ADMIN_SCOPES,
  ALLY_SCOPES,
  getUserScopes
};
