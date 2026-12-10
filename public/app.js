const $ = (id) => document.getElementById(id);
function setCode(status, text) {
  const el = $('code');
  el.textContent = status ? `${status} ${text || ''}`.trim() : '';
  el.className = 'code' + (status ? ' s' + String(status)[0] : '');
}
async function call(url, method = 'GET', body) {
  const r = await fetch(url, { method, headers: { 'Content-Type': 'application/json' },
    body: body && JSON.stringify(body) });
  const data = await r.json().catch(() => ({}));
  setCode(r.status, r.statusText);
  $('out').textContent = JSON.stringify(data, null, 2);
  return data;
}
function validated(isRegister) {
  const c = { email: $('email').value.trim(), password: $('password').value };
  if (!c.email || !c.password) { setCode(); $('out').textContent = 'Client validation: email and password are required'; return null; }
  if (isRegister && !/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(c.email)) { setCode(); $('out').textContent = 'Client validation: enter a valid email'; return null; }
  return c;
}
async function refresh() {
  const d = await (await fetch('/api/session')).json();
  // Display only; the server enforces every permission.
  const u = d.user;
  $('status').textContent = u ? `${u.email} \u00b7 ${u.role}` : 'Not logged in';
  $('status').className = 'pill ' + (!u ? 'pill-off' : u.role === 'Admin' ? 'pill-admin' : 'pill-user');
}
$('register').onclick = () => { const c = validated(true); if (c) call('/api/register', 'POST', c); };
$('login').onclick = async () => { const c = validated(); if (!c) return; await call('/api/login', 'POST', c); refresh(); };
$('logout').onclick = async () => { await call('/api/logout', 'POST', {}); refresh(); };
document.querySelectorAll('[data-url]').forEach(b => b.onclick = () => call(b.dataset.url));
refresh();
