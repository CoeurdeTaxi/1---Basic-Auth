const crypto = require('crypto');
const db = require('../config/db');

const saveOAuthSession = (state, provider, codeVerifier) => db
  .prepare(
    'INSERT INTO oauth_sessions (state, provider, code_verifier) VALUES (?, ?, ?)'
  )
  .run(state, provider, codeVerifier);

const getOAuthSession = state => db
  .prepare(
    'SELECT state, provider, code_verifier FROM oauth_sessions WHERE state = ?'
  )
  .get(state);

const deleteOAuthSession = state => db
  .prepare('DELETE FROM oauth_sessions WHERE state = ?')
  .run(state);

const deleteExpiredOAuthSessions = () => db
  .prepare(
    "DELETE FROM oauth_sessions WHERE created_at < datetime('now', '-10 minutes')"
  )
  .run();

const buildInternalUsername = profile => {
  const providerIdHash = crypto
    .createHash('sha256')
    .update(`${profile.provider}:${profile.providerId}`)
    .digest('hex')
    .slice(0, 16);

  return `${profile.provider}_${providerIdHash}`;
};

const upsertOAuthUser = profile => {
  const provider = String(profile.provider || '');
  const providerId = String(profile.providerId || '');

  if (!provider || !providerId) {
    throw new Error('Profil OAuth incomplet.');
  }

  const usersCount = db.prepare('SELECT COUNT(*) AS count FROM users').get().count;
  const role = usersCount === 0 ? 'ADMIN' : 'USER';
  const username = buildInternalUsername({ provider, providerId });
  const displayName = profile.displayName || profile.email || username;

  db.prepare(`
    INSERT INTO users (
      username,
      password_hash,
      role,
      provider,
      provider_id,
      email,
      display_name,
      two_factor_enabled
    )
    VALUES (?, '', ?, ?, ?, ?, ?, 1)
    ON CONFLICT(provider, provider_id) DO UPDATE SET
      email = excluded.email,
      display_name = excluded.display_name
  `).run(
    username,
    role,
    provider,
    providerId,
    profile.email || null,
    displayName
  );

  return db
    .prepare(`
      SELECT id, username, role, provider, provider_id, email, display_name
      FROM users
      WHERE provider = ? AND provider_id = ?
    `)
    .get(provider, providerId);
};

module.exports = {
  deleteExpiredOAuthSessions,
  deleteOAuthSession,
  getOAuthSession,
  saveOAuthSession,
  upsertOAuthUser
};
