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
  saveOAuthSession
} = require('../models/oauthModel');
const { getAuthorizationUrl } = require('../services/oauthService');

const router = express.Router();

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

module.exports = router;
