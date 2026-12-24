async function redirectAuthenticatedSession() {
  try {
    const response = await fetch("/api/session", { cache: "no-store" });
    if (!response.ok) return;
    const session = await response.json();
    if (session.authenticated) window.location.replace("/home.html");
  } catch (error) {
    // Keep the sign-in form available if the session endpoint is unavailable.
  }
}

document.querySelector("#login").addEventListener("submit", async event => {
  event.preventDefault();
  const form = new FormData(event.currentTarget);
  const response = await fetch("/api/login", {
    method: "POST",
    body: new URLSearchParams(form),
    headers: { "Content-Type": "application/x-www-form-urlencoded" },
  });
  const body = await response.text();
  document.querySelector("#result").textContent = body;
  if (response.ok) {
    window.location.href = "/home.html";
  }
});

redirectAuthenticatedSession();
