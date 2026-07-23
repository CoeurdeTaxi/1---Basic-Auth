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

module.exports = {
  deleteExpiredOAuthSessions,
  deleteOAuthSession,
  getOAuthSession,
  saveOAuthSession
};
