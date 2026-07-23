const messageElement = document.getElementById('welcome-message');
const secretsGrid = document.getElementById('secrets-grid');
const secretsMessage = document.getElementById('secrets-message');
const missionsGrid = document.getElementById('missions-grid');
const missionsMessage = document.getElementById('missions-message');

async function fetchWithRetry(url, options = {}) {
  const requestOptions = {
    credentials: 'same-origin',
    ...options
  };

  let response = await fetch(url, requestOptions);

  if (response.status === 401) {
    console.warn('JWT expire. Tentative de rafraichissement automatique...');
    const refreshResponse = await fetch('/api/auth/refresh', {
      method: 'POST',
      credentials: 'same-origin'
    });

    if (refreshResponse.ok) {
      console.log('Nouveau JWT obtenu. Rejeu de la requete initiale.');
      response = await fetch(url, requestOptions);
    } else {
      console.error('Refresh token invalide ou revoque.');
      window.location.href = '/auth/login';
      return null;
    }
  }

  return response;
}

async function loadCurrentUser() {
  const response = await fetchWithRetry('/api/me');

  if (!response) {
    return;
  }

  if (!response.ok) {
    messageElement.style.color = 'red';
    messageElement.innerText = 'Impossible de charger le profil.';
    return;
  }

  const user = await response.json();
  const displayName = user.displayName || user.username;

  messageElement.style.color = 'green';
  messageElement.innerText = `Bienvenue, Justicier ${displayName}`;
}

async function loadSecrets() {
  const response = await fetchWithRetry('/api/secrets');

  if (!response) {
    return;
  }

  if (!response.ok) {
    secretsMessage.style.color = 'red';
    secretsMessage.innerText = "Impossible de charger l'arsenal.";
    return;
  }

  const secrets = await response.json();
  secretsGrid.innerText = '';

  for (const secret of secrets) {
    const card = document.createElement('article');
    card.className = 'secret-card';

    const title = document.createElement('h3');
    title.innerText = secret.name;

    const description = document.createElement('p');
    description.innerText = secret.desc;

    card.append(title, description);
    secretsGrid.appendChild(card);
  }

  secretsMessage.innerText = secrets.length
    ? ''
    : 'Aucun gadget disponible.';
}

async function loadBatAuthMissions() {
  const response = await fetchWithRetry('/api/bat-auth/missions');

  if (!response) {
    return;
  }

  if (!response.ok) {
    missionsMessage.style.color = 'red';
    missionsMessage.innerText = 'Impossible de charger les missions Bat-Auth.';
    return;
  }

  const missions = await response.json();
  missionsGrid.innerText = '';

  for (const mission of missions) {
    const card = document.createElement('article');
    card.className = 'secret-card';

    const title = document.createElement('h3');
    title.innerText = mission.title;

    const priority = document.createElement('p');
    priority.innerText = `Priorite : ${mission.priority}`;

    const assignedTo = document.createElement('p');
    assignedTo.innerText = `Agent : ${mission.assignedTo}`;

    card.append(title, priority, assignedTo);
    missionsGrid.appendChild(card);
  }

  missionsMessage.innerText = missions.length
    ? ''
    : 'Connexion via Bat-Auth requise pour afficher les missions.';
}

loadCurrentUser().catch(() => {
  messageElement.style.color = 'red';
  messageElement.innerText = 'Impossible de charger le profil.';
});

loadSecrets().catch(() => {
  secretsMessage.style.color = 'red';
  secretsMessage.innerText = "Impossible de charger l'arsenal.";
});

loadBatAuthMissions().catch(() => {
  missionsMessage.style.color = 'red';
  missionsMessage.innerText = 'Impossible de charger les missions Bat-Auth.';
});
