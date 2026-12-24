async function show(url, target="#result") {
  const response = await fetch(url);
  const body = await response.text();
  document.querySelector(target).textContent = body;
}

async function refresh() {
  try {
    const sessionResponse = await fetch('/api/session', { cache: 'no-store' });
    if (sessionResponse.status === 401) {
      window.location.replace('/index.html');
      return;
    }
    const session = await sessionResponse.json();
    if (!session.authenticated) {
      window.location.replace('/index.html');
      return;
    }
    await (await fetch('/api/health', { cache: 'no-store' })).json();
    document.querySelector('#runtimeStatus').textContent = 'Backend healthy';
    document.querySelector('#backendMetric').textContent = 'Healthy';
    document.querySelector('#sessionMetric').textContent = 'Authenticated';
  } catch (error) {
    document.querySelector('#runtimeStatus').textContent = 'Backend unavailable';
    document.querySelector('#backendMetric').textContent = 'Unavailable';
  }
}

document.querySelector('#health').addEventListener('click', () => show('/api/health'));
document.querySelector('#workload').addEventListener('click', () => show('/api/workload'));
document.querySelector('#session').addEventListener('click', () => show('/api/session'));
document.querySelector('#logout').addEventListener('click', async () => {
  const button = document.querySelector('#logout');
  button.disabled = true;
  try {
    const response = await fetch('/api/logout', { method: 'POST', cache: 'no-store' });
    if (!response.ok) throw new Error('Logout failed');
    window.location.replace('/index.html');
  } catch (error) {
    button.disabled = false;
    document.querySelector('#runtimeStatus').textContent = 'Logout failed';
  }
});
document.querySelector('#echo').addEventListener('click', async () => {
  const form = new FormData();
  form.set('message', document.querySelector('#message').value);
  const response = await fetch('/api/echo', { method: 'POST', body: form });
  document.querySelector('#echoResult').textContent = await response.text();
});
refresh();
