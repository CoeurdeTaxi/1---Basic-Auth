const express = require('express');
const {
  getProvider,
  isProviderConfigured
} = require('../config/oauthProviders');
const {
  generateCodeChallenge,
  generateCodeVerifier,
  generateState
} = require('../utils/pkce');
const {
  deleteExpiredOAuthSessions,
  deleteOAuthSession,
  getOAuthSession,
  saveOAuthSession,
  upsertOAuthUser
} = require('../models/oauthModel');
const {
  issueAuthCookies,
  revokeRefreshTokenFromRequest
} = require('../services/authSessionService');
const {
  setBatAuthAccessTokenCookie
} = require('../utils/tokens');
const {
  exchangeCodeForTokens,
  fetchProviderProfile,
  getAuthorizationUrl
} = require('../services/oauthService');

const router = express.Router();

const redirectOAuthError = (res, message) => {
  const url = new URL('/auth/oauth-error', 'http://localhost');

  url.searchParams.append('message', message);

  return res.redirect(`${url.pathname}${url.search}`);
};

router.get('/login/:provider', (req, res) => {
  const provider = getProvider(req.params.provider);

  if (!provider) {
    return res.status(404).send('Fournisseur OAuth inconnu.');
  }

  if (!isProviderConfigured(provider)) {
    return res.status(500).send('Fournisseur OAuth non configure.');
  }

  const state = generateState();
  const codeVerifier = generateCodeVerifier();
  const codeChallenge = generateCodeChallenge(codeVerifier);

  deleteExpiredOAuthSessions();
  saveOAuthSession(state, provider.id, codeVerifier);

  return res.redirect(getAuthorizationUrl(provider, state, codeChallenge));
});

router.get('/callback/:provider', async (req, res) => {
  const provider = getProvider(req.params.provider);

  if (!provider) {
    return redirectOAuthError(res, 'Fournisseur OAuth inconnu.');
  }

  if (req.query.error) {
    return redirectOAuthError(
      res,
      req.query.error_description || 'Connexion annulee par le fournisseur.'
    );
  }

  const code = typeof req.query.code === 'string' ? req.query.code : '';
  const state = typeof req.query.state === 'string' ? req.query.state : '';

  if (!code || !state) {
    return redirectOAuthError(res, 'Callback OAuth incomplet.');
  }

  const session = getOAuthSession(state);

  if (!session || session.provider !== provider.id) {
    return res.status(403).send('Etat OAuth invalide.');
  }

  deleteOAuthSession(state);

  try {
    const tokens = await exchangeCodeForTokens(
      provider,
      code,
      session.code_verifier
    );
    const { profile, emails } = await fetchProviderProfile(provider, tokens);
    const user = upsertOAuthUser(provider.mapProfile(profile, emails));

    revokeRefreshTokenFromRequest(req);
    issueAuthCookies(res, user);

    if (provider.id === 'bat-auth' && tokens.access_token) {
      setBatAuthAccessTokenCookie(res, tokens.access_token);
    }

    return res.redirect('/bat-computer');
  } catch (err) {
    return redirectOAuthError(res, 'Authentification externe impossible.');
  }
});

module.exports = router;
