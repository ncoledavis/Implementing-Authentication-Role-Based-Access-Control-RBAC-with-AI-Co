const $ = (id) => document.getElementById(id);
const cell = (tr, text) => { const td = document.createElement('td'); td.textContent = text ?? ''; tr.appendChild(td); };

$('logout').onclick = async () => {
  await fetch('/api/logout', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  location.href = '/';
};

// All data comes from the API, which enforces access on the server. Values are rendered with textContent only.
const pages = {
  async public() {
    const d = await (await fetch('/api/public')).json();
    $('msg').textContent = d.message;
  },
  async profile() {
    const r = await fetch('/api/profile');
    if (!r.ok) { $('msg').textContent = 'Session expired. Please log in again.'; return; }
    const { user } = await r.json();
    for (const [k, v] of [['ID', user.id], ['Email', user.email], ['Role', user.role], ['Created', user.created_at || 'built-in account']]) {
      const dt = document.createElement('dt'), dd = document.createElement('dd');
      dt.textContent = k; dd.textContent = v; $('info').append(dt, dd);
    }
  },
  async admin() {
    const r = await fetch('/api/admin/users');
    if (!r.ok) { $('msg').textContent = `Request failed (${r.status})`; return; }
    const { users } = await r.json();
    const body = document.querySelector('#users tbody');
    for (const u of users) {
      const tr = document.createElement('tr');
      cell(tr, u.id); cell(tr, u.email); cell(tr, u.role); cell(tr, u.created_at || 'built-in');
      body.appendChild(tr);
    }
    $('msg').textContent = `${users.length} user(s)`;
  },
};
pages[document.body.dataset.page]?.();
