const loginForm = document.getElementById('login-form');
const loginMessage = document.getElementById('login-message');
const verifyPanel = document.getElementById('verify-2fa-panel');
const verifyCodeInput = document.getElementById('code-2fa');
const verifyButton = document.getElementById('verify-2fa-button');
const setupPanel = document.getElementById('setup-2fa-panel');
const setupCodeInput = document.getElementById('setup-code');
const confirmSetupButton = document.getElementById('confirm-setup-button');
const qrCodeImage = document.getElementById('qr-code');
const backupSecret = document.getElementById('backup-secret');

let currentUsername = '';

const setMessage = (message, isSuccess = false) => {
  loginMessage.style.color = isSuccess ? 'green' : 'red';
  loginMessage.innerText = message;
};

const readJson = async response => {
  const text = await response.text();

  if (!text) {
    return {};
  }

  try {
    return JSON.parse(text);
  } catch (err) {
    return { error: text };
  }
};

const hide2FAPanels = () => {
  verifyPanel.hidden = true;
  setupPanel.hidden = true;
};

const request2FASetup = async () => {
  const response = await fetch('/api/auth/setup-2fa', {
    method: 'POST',
    credentials: 'same-origin'
  });
  const data = await readJson(response);

  if (!response.ok) {
    setMessage(data.error || 'Impossible de generer la 2FA.');
    return;
  }

  qrCodeImage.src = data.qrCode;
  qrCodeImage.hidden = false;
  backupSecret.innerText = data.secret || '';
  verifyPanel.hidden = true;
  setupPanel.hidden = false;
};

loginForm.addEventListener('submit', async event => {
  event.preventDefault();

  const username = document.getElementById('username').value.trim();
  const password = document.getElementById('password').value;
  const submitButton = loginForm.querySelector('button[type="submit"]');

  currentUsername = username;
  submitButton.disabled = true;
  hide2FAPanels();
  loginMessage.innerText = '';

  try {
    const response = await fetch('/auth/login', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });
    const data = await readJson(response);

    if (data.requires2FA) {
      currentUsername = data.username || username;
      setMessage(data.message || 'Code 2FA requis.', true);
      verifyPanel.hidden = false;
      verifyCodeInput.focus();
      return;
    }

    if (data.requires2FASetup) {
      currentUsername = data.username || username;
      setMessage(data.error || 'Activation 2FA obligatoire.');
      await request2FASetup();
      setupCodeInput.focus();
      return;
    }

    setMessage(data.error || 'Connexion refusee.');
  } catch (err) {
    setMessage('Impossible de contacter le serveur.');
  } finally {
    submitButton.disabled = false;
  }
});

verifyButton.addEventListener('click', async () => {
  verifyButton.disabled = true;
  loginMessage.innerText = '';

  try {
    const response = await fetch('/api/verify-2fa', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        username: currentUsername,
        code: verifyCodeInput.value
      })
    });
    const data = await readJson(response);

    if (response.ok && data.success) {
      window.location.href = '/bat-computer';
      return;
    }

    setMessage(data.error || 'Code 2FA invalide.');
  } catch (err) {
    setMessage('Impossible de verifier le code 2FA.');
  } finally {
    verifyButton.disabled = false;
  }
});

confirmSetupButton.addEventListener('click', async () => {
  confirmSetupButton.disabled = true;
  loginMessage.innerText = '';

  try {
    const response = await fetch('/api/auth/confirm-2fa', {
      method: 'POST',
      credentials: 'same-origin',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ code: setupCodeInput.value })
    });
    const data = await readJson(response);

    if (response.ok && data.success) {
      window.location.href = '/bat-computer';
      return;
    }

    setMessage(data.error || 'Activation 2FA refusee.');
  } catch (err) {
    setMessage('Impossible de confirmer la 2FA.');
  } finally {
    confirmSetupButton.disabled = false;
  }
});
