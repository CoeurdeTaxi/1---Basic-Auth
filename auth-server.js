require('dotenv').config({ quiet: true });

const bcrypt = require('bcrypt');
const crypto = require('crypto');
const Database = require('better-sqlite3');
const express = require('express');
const jwt = require('jsonwebtoken');

const app = express();
const db = new Database('bat_auth_provider.db');

const PORT = process.env.BAT_AUTH_PROVIDER_PORT || 4000;
const ISSUER = process.env.BAT_AUTH_ISSUER || `http://localhost:${PORT}`;
const CLIENT_ID = process.env.BAT_AUTH_CLIENT_ID || 'bat-client';
const REDIRECT_URI = process.env.BAT_AUTH_REDIRECT_URI ||
  'http://localhost:3000/api/auth/callback/bat-auth';
const JWT_SECRET = process.env.BAT_AUTH_JWT_SECRET || process.env.JWT_SECRET;
const DEMO_EMAIL = process.env.BAT_AUTH_DEMO_EMAIL || 'bruce@batcave.test';
const DEMO_PASSWORD = process.env.BAT_AUTH_DEMO_PASSWORD || 'BatAuth123!';
const DEMO_NAME = process.env.BAT_AUTH_DEMO_NAME || 'Bruce Wayne';
const CODE_TTL_MS = 5 * 60 * 1000;

if (!JWT_SECRET) {
  throw new Error('BAT_AUTH_JWT_SECRET ou JWT_SECRET doit etre defini.');
}

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

db.prepare(`
  CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    email TEXT UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    name TEXT NOT NULL
  )
`).run();

db.prepare(`
  CREATE TABLE IF NOT EXISTS authorization_codes (
    code TEXT PRIMARY KEY,
    client_id TEXT NOT NULL,
    redirect_uri TEXT NOT NULL,
    user_id INTEGER NOT NULL,
    code_challenge TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
  )
`).run();

const seedUser = () => {
  const existingUser = db
    .prepare('SELECT id FROM users WHERE email = ?')
    .get(DEMO_EMAIL);

  if (existingUser) {
    return;
  }

  db.prepare(
    'INSERT INTO users (email, password_hash, name) VALUES (?, ?, ?)'
  ).run(DEMO_EMAIL, bcrypt.hashSync(DEMO_PASSWORD, 10), DEMO_NAME);
};

const escapeHtml = value => String(value || '')
  .replace(/&/g, '&amp;')
  .replace(/</g, '&lt;')
  .replace(/>/g, '&gt;')
  .replace(/"/g, '&quot;')
  .replace(/'/g, '&#39;');

const createCodeChallenge = verifier => crypto
  .createHash('sha256')
  .update(verifier)
  .digest()
  .toString('base64url');

const isAuthorizeRequestValid = query => (
  query.response_type === 'code' &&
  query.client_id === CLIENT_ID &&
  query.redirect_uri === REDIRECT_URI &&
  typeof query.code_challenge === 'string' &&
  query.code_challenge.length > 0
);

const renderAuthorizeForm = (query, error = '') => `
<!doctype html>
<html lang="fr">
  <head>
    <meta charset="utf-8">
    <meta name="viewport" content="width=device-width, initial-scale=1">
    <title>Bat-Auth</title>
    <style>
      body {
        min-height: 100vh;
        margin: 0;
        display: grid;
        place-items: center;
        color: #f5f7fb;
        font-family: Arial, Helvetica, sans-serif;
        background: #090d14;
      }
      main {
        width: min(100% - 32px, 420px);
        padding: 28px;
        border: 1px solid #273142;
        border-radius: 8px;
        background: #111827;
      }
      label, input, button, a {
        display: block;
        width: 100%;
      }
      label {
        margin-top: 14px;
        color: #aeb7c7;
        font-weight: 700;
      }
      input, button {
        min-height: 44px;
        border-radius: 6px;
        font: inherit;
      }
      input {
        margin-top: 6px;
        border: 1px solid #273142;
        padding: 10px 12px;
        color: #f5f7fb;
        background: #0b1020;
      }
      button {
        margin-top: 18px;
        border: 0;
        font-weight: 700;
        background: #f4c430;
      }
      a {
        margin-top: 14px;
        color: #f4c430;
        text-align: center;
      }
      .error {
        color: #ff8a8a;
        font-weight: 700;
      }
    </style>
  </head>
  <body>
    <main>
      <h1>Bat-Auth</h1>
      ${error ? `<p class="error">${escapeHtml(error)}</p>` : ''}
      <form method="post" action="/authorize">
        <input type="hidden" name="client_id" value="${escapeHtml(query.client_id)}">
        <input type="hidden" name="redirect_uri" value="${escapeHtml(query.redirect_uri)}">
        <input type="hidden" name="response_type" value="${escapeHtml(query.response_type)}">
        <input type="hidden" name="scope" value="${escapeHtml(query.scope)}">
        <input type="hidden" name="state" value="${escapeHtml(query.state)}">
        <input type="hidden" name="code_challenge" value="${escapeHtml(query.code_challenge)}">
        <label for="email">Email</label>
        <input id="email" name="email" type="email" autocomplete="username" required>
        <label for="password">Mot de passe</label>
        <input id="password" name="password" type="password" autocomplete="current-password" required>
        <button type="submit">Autoriser la Batcave</button>
      </form>
      <a href="${escapeHtml(query.redirect_uri)}?error=access_denied&state=${escapeHtml(query.state)}">
        Annuler
      </a>
    </main>
  </body>
</html>
`;

seedUser();

app.get('/authorize', (req, res) => {
  if (!isAuthorizeRequestValid(req.query)) {
    return res.status(400).send('Requete OAuth invalide.');
  }

  return res.send(renderAuthorizeForm(req.query));
});

app.post('/authorize', async (req, res) => {
  if (!isAuthorizeRequestValid(req.body)) {
    return res.status(400).send('Requete OAuth invalide.');
  }

  const email = typeof req.body.email === 'string'
    ? req.body.email.trim()
    : '';
  const password = typeof req.body.password === 'string'
    ? req.body.password
    : '';
  const user = db
    .prepare('SELECT * FROM users WHERE email = ?')
    .get(email);

  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    return res.status(401).send(renderAuthorizeForm(
      req.body,
      'Identifiants Bat-Auth invalides.'
    ));
  }

  const code = crypto.randomBytes(32).toString('hex');
  const expiresAt = new Date(Date.now() + CODE_TTL_MS).toISOString();

  db.prepare(`
    INSERT INTO authorization_codes (
      code,
      client_id,
      redirect_uri,
      user_id,
      code_challenge,
      expires_at
    )
    VALUES (?, ?, ?, ?, ?, ?)
  `).run(
    code,
    req.body.client_id,
    req.body.redirect_uri,
    user.id,
    req.body.code_challenge,
    expiresAt
  );

  const redirectUrl = new URL(req.body.redirect_uri);

  redirectUrl.searchParams.append('code', code);
  redirectUrl.searchParams.append('state', req.body.state);

  return res.redirect(redirectUrl.toString());
});

app.post('/token', (req, res) => {
  const {
    client_id: clientId,
    code,
    code_verifier: codeVerifier,
    grant_type: grantType,
    redirect_uri: redirectUri
  } = req.body;

  if (grantType !== 'authorization_code' || clientId !== CLIENT_ID) {
    return res.status(400).json({ error: 'invalid_request' });
  }

  const authorizationCode = db
    .prepare(`
      SELECT authorization_codes.*, users.email, users.name
      FROM authorization_codes
      JOIN users ON users.id = authorization_codes.user_id
      WHERE authorization_codes.code = ?
    `)
    .get(code);

  if (
    !authorizationCode ||
    authorizationCode.redirect_uri !== redirectUri ||
    typeof codeVerifier !== 'string'
  ) {
    return res.status(400).json({ error: 'invalid_grant' });
  }

  db.prepare('DELETE FROM authorization_codes WHERE code = ?').run(code);

  if (new Date() > new Date(authorizationCode.expires_at)) {
    return res.status(400).json({ error: 'expired_code' });
  }

  if (createCodeChallenge(codeVerifier) !== authorizationCode.code_challenge) {
    return res.status(400).json({ error: 'invalid_pkce' });
  }

  const accessToken = jwt.sign(
    {
      sub: String(authorizationCode.user_id),
      email: authorizationCode.email,
      name: authorizationCode.name,
      scope: 'openid profile email missions:read'
    },
    JWT_SECRET,
    {
      audience: 'bat-resource-server',
      expiresIn: '15m',
      issuer: ISSUER
    }
  );

  return res.json({
    access_token: accessToken,
    expires_in: 900,
    scope: 'openid profile email missions:read',
    token_type: 'Bearer'
  });
});

app.listen(PORT, () => {
  console.log(`Bat-Auth demarre sur http://localhost:${PORT}`);
});
