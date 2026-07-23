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

const readJsonResponse = async response => {
  const text = await response.text();

  if (!text) {
    return {};
  }

  try {
    return JSON.parse(text);
  } catch (err) {
    return { raw: text };
  }
};

const assertSuccessfulResponse = async response => {
  const data = await readJsonResponse(response);

  if (!response.ok || data.error) {
    throw new Error(JSON.stringify(data));
  }

  return data;
};

const getTokenParameters = (provider, code, codeVerifier) => {
  const params = new URLSearchParams({
    client_id: provider.clientId(),
    code,
    grant_type: 'authorization_code',
    redirect_uri: provider.redirectUri(),
    code_verifier: codeVerifier
  });

  const clientSecret = provider.clientSecret();

  if (clientSecret) {
    params.append('client_secret', clientSecret);
  }

  return params;
};

const exchangeCodeForTokens = async (provider, code, codeVerifier) => {
  const params = getTokenParameters(provider, code, codeVerifier);
  const headers = { Accept: 'application/json' };

  if (provider.tokenMethod === 'GET') {
    const url = new URL(provider.tokenEndpoint());

    for (const [key, value] of params.entries()) {
      url.searchParams.append(key, value);
    }

    return assertSuccessfulResponse(await fetch(url.toString(), { headers }));
  }

  const response = await fetch(provider.tokenEndpoint(), {
    method: 'POST',
    headers: {
      ...headers,
      'Content-Type': 'application/x-www-form-urlencoded'
    },
    body: params
  });

  return assertSuccessfulResponse(response);
};

const decodeJwtPayload = token => {
  const payload = token && token.split('.')[1];

  if (!payload) {
    throw new Error('Jeton JWT illisible.');
  }

  return JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
};

const fetchBearerJson = async (url, accessToken, headers = {}) => {
  const response = await fetch(url, {
    headers: {
      Accept: 'application/json',
      Authorization: `Bearer ${accessToken}`,
      ...headers
    }
  });

  return assertSuccessfulResponse(response);
};

const fetchGoogleProfile = async (provider, tokens) => {
  if (tokens.access_token) {
    return fetchBearerJson(provider.userInfoEndpoint(), tokens.access_token);
  }

  return decodeJwtPayload(tokens.id_token);
};

const fetchGitHubProfile = async (provider, tokens) => {
  const githubHeaders = {
    'X-GitHub-Api-Version': provider.apiVersion()
  };
  const profile = await fetchBearerJson(
    provider.userInfoEndpoint(),
    tokens.access_token,
    githubHeaders
  );
  let emails = [];

  try {
    emails = await fetchBearerJson(
      provider.emailsEndpoint(),
      tokens.access_token,
      githubHeaders
    );
  } catch (err) {
    emails = [];
  }

  return { emails, profile };
};

const fetchFacebookProfile = async (provider, tokens) => {
  const url = new URL(provider.userInfoEndpoint());

  url.searchParams.append('fields', 'id,name,email');
  url.searchParams.append('access_token', tokens.access_token);

  return assertSuccessfulResponse(await fetch(url.toString(), {
    headers: { Accept: 'application/json' }
  }));
};

const fetchProviderProfile = async (provider, tokens) => {
  if (provider.id === 'google') {
    return { profile: await fetchGoogleProfile(provider, tokens), emails: [] };
  }

  if (provider.id === 'github') {
    return fetchGitHubProfile(provider, tokens);
  }

  if (provider.id === 'facebook') {
    return { profile: await fetchFacebookProfile(provider, tokens), emails: [] };
  }

  if (provider.id === 'bat-auth') {
    return { profile: decodeJwtPayload(tokens.access_token), emails: [] };
  }

  throw new Error('Fournisseur OAuth non supporte.');
};

module.exports = {
  decodeJwtPayload,
  exchangeCodeForTokens,
  fetchProviderProfile,
  getAuthorizationUrl
};
