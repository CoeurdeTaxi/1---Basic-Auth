const getBaseUrl = () => (
  process.env.PUBLIC_BASE_URL || `http://localhost:${process.env.PORT || 3000}`
);

const getCallbackUrl = providerId => (
  `${getBaseUrl()}/api/auth/callback/${providerId}`
);

const facebookVersion = process.env.FACEBOOK_API_VERSION || 'v25.0';

// Keep endpoints configurable: provider docs change, and summaries often mix
// OAuth access-token endpoints with OIDC identity-token endpoints.
const providers = {
  google: {
    id: 'google',
    label: 'Google',
    clientId: () => process.env.GOOGLE_CLIENT_ID,
    clientSecret: () => process.env.GOOGLE_CLIENT_SECRET,
    authorizationEndpoint: () => (
      process.env.GOOGLE_AUTH_ENDPOINT ||
      'https://accounts.google.com/o/oauth2/v2/auth'
    ),
    tokenEndpoint: () => (
      process.env.GOOGLE_TOKEN_ENDPOINT ||
      'https://oauth2.googleapis.com/token'
    ),
    userInfoEndpoint: () => (
      process.env.GOOGLE_USERINFO_ENDPOINT ||
      'https://openidconnect.googleapis.com/v1/userinfo'
    ),
    redirectUri: () => process.env.GOOGLE_REDIRECT_URI || getCallbackUrl('google'),
    scopes: ['openid', 'profile', 'email'],
    tokenMethod: 'POST',
    mapProfile: profile => ({
      provider: 'google',
      providerId: profile.sub,
      email: profile.email || null,
      displayName: profile.name || profile.email || 'Google user'
    })
  },
  github: {
    id: 'github',
    label: 'GitHub',
    clientId: () => process.env.GITHUB_CLIENT_ID,
    clientSecret: () => process.env.GITHUB_CLIENT_SECRET,
    authorizationEndpoint: () => (
      process.env.GITHUB_AUTH_ENDPOINT ||
      'https://github.com/login/oauth/authorize'
    ),
    tokenEndpoint: () => (
      process.env.GITHUB_TOKEN_ENDPOINT ||
      'https://github.com/login/oauth/access_token'
    ),
    userInfoEndpoint: () => (
      process.env.GITHUB_USERINFO_ENDPOINT ||
      'https://api.github.com/user'
    ),
    emailsEndpoint: () => (
      process.env.GITHUB_EMAILS_ENDPOINT ||
      'https://api.github.com/user/emails'
    ),
    redirectUri: () => process.env.GITHUB_REDIRECT_URI || getCallbackUrl('github'),
    scopes: ['read:user', 'user:email'],
    tokenMethod: 'POST',
    apiVersion: () => process.env.GITHUB_API_VERSION || '2026-03-10',
    mapProfile: (profile, emails = []) => {
      const primaryEmail = emails.find(email => email.primary && email.verified);

      return {
        provider: 'github',
        providerId: String(profile.id),
        email: profile.email || (primaryEmail && primaryEmail.email) || null,
        displayName: profile.name || profile.login || 'GitHub user'
      };
    }
  },
  facebook: {
    id: 'facebook',
    label: 'Facebook',
    clientId: () => process.env.FACEBOOK_CLIENT_ID,
    clientSecret: () => process.env.FACEBOOK_CLIENT_SECRET,
    authorizationEndpoint: () => (
      process.env.FACEBOOK_AUTH_ENDPOINT ||
      `https://www.facebook.com/${facebookVersion}/dialog/oauth`
    ),
    tokenEndpoint: () => (
      process.env.FACEBOOK_TOKEN_ENDPOINT ||
      `https://graph.facebook.com/${facebookVersion}/oauth/access_token`
    ),
    userInfoEndpoint: () => (
      process.env.FACEBOOK_USERINFO_ENDPOINT ||
      `https://graph.facebook.com/${facebookVersion}/me`
    ),
    redirectUri: () => (
      process.env.FACEBOOK_REDIRECT_URI || getCallbackUrl('facebook')
    ),
    scopes: ['public_profile', 'email'],
    tokenMethod: 'GET',
    mapProfile: profile => ({
      provider: 'facebook',
      providerId: profile.id,
      email: profile.email || null,
      displayName: profile.name || 'Facebook user'
    })
  },
  'bat-auth': {
    id: 'bat-auth',
    label: 'Bat-Auth',
    clientId: () => process.env.BAT_AUTH_CLIENT_ID || 'bat-client',
    clientSecret: () => process.env.BAT_AUTH_CLIENT_SECRET || '',
    authorizationEndpoint: () => (
      process.env.BAT_AUTH_AUTH_ENDPOINT ||
      'http://localhost:4000/authorize'
    ),
    tokenEndpoint: () => (
      process.env.BAT_AUTH_TOKEN_ENDPOINT ||
      'http://localhost:4000/token'
    ),
    resourceEndpoint: () => (
      process.env.BAT_AUTH_RESOURCE_ENDPOINT ||
      'http://localhost:5000/api/missions'
    ),
    redirectUri: () => process.env.BAT_AUTH_REDIRECT_URI || getCallbackUrl('bat-auth'),
    scopes: ['openid', 'profile', 'email', 'missions:read'],
    tokenMethod: 'POST',
    allowMissingSecret: true,
    mapProfile: profile => ({
      provider: 'bat-auth',
      providerId: profile.sub,
      email: profile.email || null,
      displayName: profile.name || profile.email || 'Bat-Auth user'
    })
  }
};

const getProvider = providerId => providers[providerId] || null;

const isProviderConfigured = provider => (
  Boolean(provider.clientId()) &&
  (provider.allowMissingSecret || Boolean(provider.clientSecret()))
);

module.exports = {
  getProvider,
  isProviderConfigured,
  providers
};
