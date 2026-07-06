document.getElementById('register-form').onsubmit = async e => {
  e.preventDefault();

  const username = document.getElementById('username').value;
  const password = document.getElementById('password').value;
  const submitButton = e.target.querySelector('button[type="submit"]');
  const messageElement = document.getElementById('message');

  submitButton.disabled = true;
  messageElement.innerText = '';

  try {
    const response = await fetch('/auth/register', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ username, password })
    });

    const message = await response.text();

    if (response.ok) {
      messageElement.style.color = 'green';
      messageElement.innerText = message || 'Inscription reussie !';
      e.target.reset();
    } else {
      messageElement.style.color = 'red';
      messageElement.innerText = message || "Erreur lors de l'inscription.";
    }
  } catch (err) {
    messageElement.style.color = 'red';
    messageElement.innerText = 'Impossible de contacter le serveur.';
  } finally {
    submitButton.disabled = false;
  }
};
