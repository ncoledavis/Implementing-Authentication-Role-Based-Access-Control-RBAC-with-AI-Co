const $ = (id) => document.getElementById(id);
async function call(url, method = 'GET', body) {
  const r = await fetch(url, { method, headers: { 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  $('out').textContent = `${r.status} ${r.statusText}\n` + JSON.stringify(data, null, 2);
  return data;
}
function validated(isRegister) {
  const c = { email: $('email').value.trim(), password: $('password').value };
  if (!c.email || !c.password) { $('out').textContent = 'Client validation: email and password are required'; return null; }
  if (isRegister && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(c.email)) { $('out').textContent = 'Client validation: enter a valid email'; return null; }
  return c;
}
async function refresh() {
  const d = await (await fetch('/api/session')).json();
  // Display only; the server enforces every permission.
  $('status').textContent = d.user ? `Logged in as ${d.user.email} (${d.user.role})` : 'Not logged in';
}
$('register').onclick = () => { const c = validated(true); if (c) call('/api/register', 'POST', c); };
$('login').onclick = async () => { const c = validated(); if (!c) return; await call('/api/login', 'POST', c); refresh(); };
$('logout').onclick = async () => { await call('/api/logout', 'POST', {}); refresh(); };
document.querySelectorAll('[data-url]').forEach(b => b.onclick = () => call(b.dataset.url));
refresh();
