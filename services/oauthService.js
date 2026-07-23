const getAuthorizationUrl = (provider, state, codeChallenge) => {
  const url = new URL(provider.authorizationEndpoint());

  url.searchParams.append('client_id', provider.clientId());
  url.searchParams.append('redirect_uri', provider.redirectUri());
  url.searchParams.append('response_type', 'code');
  url.searchParams.append('scope', provider.scopes.join(' '));
  url.searchParams.append('state', state);
  url.searchParams.append('code_challenge', codeChallenge);
  url.searchParams.append('code_challenge_method', 'S256');

  return url.toString();
};

module.exports = {
  getAuthorizationUrl
};
