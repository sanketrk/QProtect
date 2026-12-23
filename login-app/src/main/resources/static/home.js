async function show(url, target="#result") {
  const response = await fetch(url);
  const body = await response.text();
  document.querySelector(target).textContent = body;
}

async function refresh() {
  try {
    await (await fetch('/api/health')).json();
    document.querySelector('#runtimeStatus').textContent = 'Backend healthy';
    document.querySelector('#backendMetric').textContent = 'Healthy';
    const session = await (await fetch('/api/session')).json();
    document.querySelector('#sessionMetric').textContent = session.authenticated ? 'Authenticated' : 'Not signed in';
  } catch (error) {
    document.querySelector('#runtimeStatus').textContent = 'Backend unavailable';
    document.querySelector('#backendMetric').textContent = 'Unavailable';
  }
}

document.querySelector('#health').addEventListener('click', () => show('/api/health'));
document.querySelector('#workload').addEventListener('click', () => show('/api/workload'));
document.querySelector('#session').addEventListener('click', () => show('/api/session'));
document.querySelector('#echo').addEventListener('click', async () => {
  const form = new FormData();
  form.set('message', document.querySelector('#message').value);
  const response = await fetch('/api/echo', { method: 'POST', body: form });
  document.querySelector('#echoResult').textContent = await response.text();
});
refresh();
