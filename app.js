'use strict';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => [...r.querySelectorAll(s)];
const esc = s => String(s).replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
const uid = () => Date.now().toString(36) + Math.random().toString(36).slice(2, 7);
const fmt = ts => new Date(ts).toLocaleString([], { dateStyle: 'medium', timeStyle: 'short' });

const DB = {
  get(k, d) { try { const v = localStorage.getItem(k); return v ? JSON.parse(v) : d; } catch (e) { return d; } },
  set(k, v) { localStorage.setItem(k, JSON.stringify(v)); }
};
const Session = {
  get() { try { return JSON.parse(sessionStorage.getItem('session')); } catch (e) { return null; } },
  set(s) { sessionStorage.setItem('session', JSON.stringify(s)); },
  clear() { sessionStorage.removeItem('session'); }
};

/* ---------- hashing (passwords + audit chain) ---------- */
function cyrb53(str, seed = 0) {
  let h1 = 0xdeadbeef ^ seed, h2 = 0x41c6ce57 ^ seed;
  for (let i = 0, ch; i < str.length; i++) {
    ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (h2 >>> 0).toString(16).padStart(8, '0') + (h1 >>> 0).toString(16).padStart(8, '0');
}
const hashPw = p => cyrb53('KLUVOTE::' + p) + cyrb53(p + '::salt', 7);

/* Admin account (password kept only as a hash) */
const ADMIN = { name: 'KLU Student', passHash: 'a1130896d06d7fbcbee004566b0617b9' };

/* ---------- masking: personal details are hidden from the admin ---------- */
const maskName = n => n.split(' ').map(w => w.length <= 2 ? w[0] + '*' : w[0] + '*'.repeat(w.length - 2) + w.slice(-1)).join(' ');
const maskEmail = e => { const [u, d] = e.split('@'); return (u[0] || '') + '***@' + (d ? d[0] + '***' + d.slice(d.lastIndexOf('.')) : '***'); };
const maskId = v => v.length <= 3 ? '***' : v.slice(0, 2) + '*'.repeat(v.length - 4 > 0 ? v.length - 4 : 1) + v.slice(-2);

/* ---------- audit trail (each entry hashes the previous one) ---------- */
function logAudit(actor, action) {
  const audit = DB.get('audit', []);
  const prev = audit.length ? audit[audit.length - 1].hash : 'GENESIS';
  const ts = Date.now();
  audit.push({ n: audit.length + 1, ts, actor, action, prev, hash: cyrb53(prev + '|' + ts + '|' + actor + '|' + action) });
  DB.set('audit', audit);
}
function verifyAudit() {
  const audit = DB.get('audit', []);
  let prev = 'GENESIS';
  for (const e of audit) {
    if (e.prev !== prev || e.hash !== cyrb53(prev + '|' + e.ts + '|' + e.actor + '|' + e.action)) return { ok: false, at: e.n };
    prev = e.hash;
  }
  return { ok: true, count: audit.length };
}

/* ---------- election helpers ---------- */
function statusOf(el) {
  const now = Date.now();
  if (now < el.start) return 'upcoming';
  if (now > el.end) return 'closed';
  return 'active';
}
function tally(el) {
  const ballots = DB.get('ballots', []).filter(b => b.electionId === el.id);
  const counts = {};
  el.candidates.forEach(c => counts[c.id] = 0);
  ballots.forEach(b => { if (b.candidateId in counts) counts[b.candidateId]++; });
  return { counts, total: ballots.length };
}
function resultsHTML(el) {
  const { counts, total } = tally(el);
  const max = Math.max(0, ...Object.values(counts));
  if (!total) return '<p class="muted">No ballots were cast.</p>';
  return el.candidates.map(c => {
    const n = counts[c.id], pct = total ? Math.round(n * 1000 / total) / 10 : 0;
    return `<div class="bar-row"><span>${esc(c.name)}</span>
      <div class="bar"><i class="${n === max && n > 0 ? 'lead' : ''}" style="width:${pct}%"></i></div>
      <span>${n} (${pct}%)</span></div>`;
  }).join('') + `<p class="muted">Total ballots: ${total}</p>`;
}

/* ---------- ui helpers ---------- */
let toastTimer;
function toast(msg, isErr) {
  const t = $('#toast'); if (!t) return;
  t.textContent = msg; t.className = isErr ? 'err' : ''; clearTimeout(toastTimer);
  toastTimer = setTimeout(() => t.classList.add('hidden'), 3500);
}
function openModal(html) {
  const root = $('#modal-root');
  root.innerHTML = `<div class="modal-back"><div class="modal" role="dialog" aria-modal="true">${html}</div></div>`;
  return root;
}
function closeModal() { $('#modal-root').innerHTML = ''; }
function confirmBox(title, text, okLabel, onOk, danger) {
  const r = openModal(`<h3>${esc(title)}</h3><p>${esc(text)}</p>
    <div class="actions"><button class="btn secondary" id="m-cancel">Cancel</button>
    <button class="btn ${danger ? 'danger' : ''}" id="m-ok">${esc(okLabel)}</button></div>`);
  $('#m-cancel', r).onclick = closeModal;
  $('#m-ok', r).onclick = () => { closeModal(); onOk(); };
}
function setupNav(render) {
  $$('.nav-btn').forEach(b => b.onclick = () => {
    $$('.nav-btn').forEach(x => x.classList.toggle('active', x === b));
    $$('main section').forEach(s => s.classList.toggle('hidden', s.id !== 'sec-' + b.dataset.sec));
    render();
  });
  $('#logout').onclick = () => { Session.clear(); location.href = 'index.html'; };
}
const activeSec = () => ($('.nav-btn.active') || {}).dataset?.sec;

/* ---------- first-run sample data ---------- */
function seed() {
  if (DB.get('elections')) return;
  const now = Date.now();
  DB.set('elections', [{
    id: uid(), title: 'Student Council President 2026',
    description: 'Choose the next President of the Student Council. One vote per student.',
    start: now - 3600e3, end: now + 7 * 864e5, published: false,
    candidates: [
      { id: 'c1', name: 'Ananya Rao' }, { id: 'c2', name: 'Rahul Verma' },
      { id: 'c3', name: 'Sneha Patel' }, { id: 'nota', name: 'None of the above' }]
  }]);
  DB.set('users', []); DB.set('ballots', []); DB.set('voted', {}); DB.set('audit', []);
  logAudit('system', 'System initialised with a sample election');
}

/* =====================================================================
   PAGE: AUTH  (index.html)  signup / login / redirection
   ===================================================================== */
function initAuth() {
  const s = Session.get();
  if (s) { location.href = s.role === 'admin' ? 'admin.html' : 'user.html'; return; }

  $$('.tab').forEach(t => t.onclick = () => {
    $$('.tab').forEach(x => x.classList.toggle('active', x === t));
    $$('[data-panel]').forEach(p => p.classList.toggle('hidden', p.dataset.panel !== t.dataset.tab));
  });

  // Signup
  $('#form-signup').onsubmit = e => {
    e.preventDefault();
    const name = $('#s-name').value.trim(), vid = $('#s-vid').value.trim(), dob = $('#s-dob').value;
    const email = $('#s-email').value.trim().toLowerCase(), pw = $('#s-pw').value, pw2 = $('#s-pw2').value;
    const err = m => $('#s-err').textContent = m;
    if (!name || !vid || !dob || !email || !pw) return err('Fill in every field.');
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return err('Enter a valid email address.');
    const age = (Date.now() - new Date(dob)) / (365.25 * 864e5);
    if (isNaN(age) || age < 18) return err('You must be 18 or older to register.');
    if (pw.length < 6 || !/[A-Za-z]/.test(pw) || !/\d/.test(pw)) return err('Password needs 6+ characters with a letter and a number.');
    if (pw !== pw2) return err('Passwords do not match.');
    const users = DB.get('users', []);
    if (users.some(u => u.email === email)) return err('That email is already registered.');
    if (users.some(u => u.voterId.toLowerCase() === vid.toLowerCase())) return err('That Voter ID is already registered.');
    if (name.toLowerCase() === ADMIN.name.toLowerCase()) return err('That name is reserved. Use your own name.');
    users.push({ id: uid(), name, voterId: vid, dob, email, passHash: hashPw(pw), status: 'pending', created: Date.now() });
    DB.set('users', users);
    logAudit('voter ' + maskId(vid), 'New voter registration submitted');
    err(''); e.target.reset();
    toast('Account created. Log in once the election office approves you.');
    $('[data-tab="login"]').click();
  };

  // Voter login
  $('#form-login').onsubmit = e => {
    e.preventDefault();
    const idv = $('#l-id').value.trim().toLowerCase(), pw = $('#l-pw').value;
    const u = DB.get('users', []).find(x => x.email === idv || x.voterId.toLowerCase() === idv);
    if (!u || u.passHash !== hashPw(pw)) { $('#l-err').textContent = 'Wrong ID/email or password.'; return; }
    Session.set({ role: 'user', id: u.id });
    logAudit('voter ' + maskId(u.voterId), 'Logged in');
    location.href = 'user.html';
  };

  // Admin login
  $('#form-admin').onsubmit = e => {
    e.preventDefault();
    const n = $('#a-name').value.trim(), pw = $('#a-pw').value;
    if (n !== ADMIN.name || hashPw(pw) !== ADMIN.passHash) {
      logAudit('unknown', 'Failed admin login attempt');
      $('#a-err').textContent = 'Wrong admin name or password.'; return;
    }
    Session.set({ role: 'admin', id: 'admin' });
    logAudit('admin', 'Admin logged in');
    location.href = 'admin.html';
  };
}

/* =====================================================================
   PAGE: USER MODULE  (user.html)
   ===================================================================== */
function initUser() {
  const s = Session.get();
  if (!s || s.role !== 'user') { location.href = 'index.html'; return; }
  const me = () => DB.get('users', []).find(u => u.id === s.id);
  if (!me()) { Session.clear(); location.href = 'index.html'; return; }
  $('#who-name').textContent = me().name;

  const renderers = { elections: renderElections, receipts: renderReceipts, verify: renderVerify, profile: renderProfile };
  const render = () => { const k = activeSec(); renderers[k](); };
  setupNav(render);

  function renderElections() {
    const u = me(), els = DB.get('elections', []), voted = DB.get('voted', {});
    let html = `<div class="section-head"><div><h2>Elections</h2><p class="muted">Your voter status: <span class="pill ${u.status}">${u.status}</span></p></div></div>`;
    if (u.status === 'pending') html += '<div class="notice">Your registration is waiting for approval. You can vote once the election office approves you.</div>';
    if (u.status === 'rejected') html += '<div class="notice">Your registration was rejected. Contact the election office.</div>';
    if (!els.length) html += '<div class="panel"><p class="muted">No elections have been scheduled yet.</p></div>';
    html += '<div class="cards">' + els.map(el => {
      const st = statusOf(el), did = (voted[el.id] || []).includes(u.id);
      let act = '';
      if (st === 'active' && u.status === 'approved' && !did) act = `<button class="btn" data-vote="${el.id}">Vote now</button>`;
      else if (did) act = '<span class="pill approved">You have voted</span>';
      else if (st === 'active') act = '<span class="muted">Voting opens once you are approved.</span>';
      if (st === 'closed' && el.published) act += `<button class="btn secondary" data-res="${el.id}">View results</button>`;
      else if (st === 'closed') act += '<span class="muted">Results not announced yet.</span>';
      return `<article class="card"><div><span class="pill ${st}">${st}</span></div>
        <h3>${esc(el.title)}</h3><p class="muted">${esc(el.description)}</p>
        <p class="muted">Opens ${fmt(el.start)}<br>Closes ${fmt(el.end)}</p>
        <p class="muted">${el.candidates.filter(c => c.id !== 'nota').length} candidates</p>
        <div class="actions">${act}</div></article>`;
    }).join('') + '</div>';
    $('#sec-elections').innerHTML = html;
    $$('[data-vote]').forEach(b => b.onclick = () => openBallot(b.dataset.vote));
    $$('[data-res]').forEach(b => b.onclick = () => {
      const el = DB.get('elections', []).find(x => x.id === b.dataset.res);
      const r = openModal(`<h3>${esc(el.title)} : results</h3>${resultsHTML(el)}<div class="actions"><button class="btn" id="m-x">Close</button></div>`);
      $('#m-x', r).onclick = closeModal;
    });
  }

  function openBallot(elId) {
    const el = DB.get('elections', []).find(x => x.id === elId);
    const r = openModal(`<h3>${esc(el.title)}</h3><p class="muted" style="margin-bottom:.8rem">Select one option. Your vote is private and cannot be changed after you confirm.</p>
      <form id="ballot">${el.candidates.map(c => `<label class="candidate"><input type="radio" name="cand" value="${c.id}"><span>${esc(c.name)}</span></label>`).join('')}
      <p class="error" id="b-err"></p>
      <div class="actions"><button type="button" class="btn secondary" id="m-cancel">Cancel</button><button class="btn danger">Cast my vote</button></div></form>`);
    $('#m-cancel', r).onclick = closeModal;
    $('#ballot', r).onsubmit = e => {
      e.preventDefault();
      const pick = (new FormData(e.target)).get('cand');
      if (!pick) { $('#b-err', r).textContent = 'Choose an option first.'; return; }
      const name = el.candidates.find(c => c.id === pick).name;
      confirmBox('Confirm your vote', `You are voting for "${name}". This cannot be undone.`, 'Confirm vote', () => castVote(el.id, pick), true);
    };
  }

  function castVote(elId, candId) {
    const u = me(), el = DB.get('elections', []).find(x => x.id === elId), voted = DB.get('voted', {});
    if (u.status !== 'approved') return toast('You are not approved to vote.', true);
    if (statusOf(el) !== 'active') return toast('This election is not open.', true);
    if ((voted[elId] || []).includes(u.id)) return toast('You have already voted in this election.', true);
    const receipt = (cyrb53(uid() + Math.random()).slice(0, 10)).toUpperCase().replace(/(.{5})(.{5})/, '$1-$2');
    const ballots = DB.get('ballots', []);
    ballots.push({ id: uid(), electionId: elId, candidateId: candId, receipt, ts: Date.now() });
    DB.set('ballots', ballots);
    (voted[elId] = voted[elId] || []).push(u.id); DB.set('voted', voted);
    const rc = DB.get('receipts_' + u.id, []);          // receipt kept for the voter only
    rc.push({ electionId: elId, title: el.title, receipt, ts: Date.now() }); DB.set('receipts_' + u.id, rc);
    logAudit('voter ' + maskId(u.voterId), 'Ballot recorded in "' + el.title + '"');
    const r = openModal(`<h3>Vote recorded</h3><p>Your ballot for "${esc(el.title)}" was submitted. Keep this receipt code:</p>
      <div class="receipt">${receipt}</div><p class="muted">The receipt proves your ballot is in the ballot box. It does not reveal who you voted for.</p>
      <div class="actions"><button class="btn" id="m-x">Done</button></div>`);
    $('#m-x', r).onclick = () => { closeModal(); render(); };
  }

  function renderReceipts() {
    const rc = DB.get('receipts_' + s.id, []);
    $('#sec-receipts').innerHTML = `<h2>My receipts</h2><p class="muted">Codes for ballots you have cast.</p>
      <div class="panel table-wrap">${rc.length ? `<table><thead><tr><th>Election</th><th>Receipt code</th><th>Time</th></tr></thead><tbody>${rc.map(x =>
        `<tr><td>${esc(x.title)}</td><td class="mono">${x.receipt}</td><td>${fmt(x.ts)}</td></tr>`).join('')}</tbody></table>` : '<p class="muted">You have not voted yet.</p>'}</div>`;
  }

  function renderVerify() {
    $('#sec-verify').innerHTML = `<h2>Verify a receipt</h2><p class="muted">Check that a receipt code exists in the ballot box.</p>
      <form class="panel" id="vf" style="max-width:420px"><div class="field"><label for="v-code">Receipt code</label><input id="v-code" placeholder="XXXXX-XXXXX"></div>
      <button class="btn">Check</button><p id="v-out" style="margin-top:.8rem"></p></form>`;
    $('#vf').onsubmit = e => {
      e.preventDefault();
      const c = $('#v-code').value.trim().toUpperCase();
      const b = DB.get('ballots', []).find(x => x.receipt === c);
      const el = b && DB.get('elections', []).find(x => x.id === b.electionId);
      $('#v-out').innerHTML = b ? `✔ Found: counted in "${esc(el ? el.title : 'an election')}" at ${fmt(b.ts)}.` : '✘ No ballot with that receipt code.';
    };
  }

  function renderProfile() {
    const u = me();
    $('#sec-profile').innerHTML = `<h2>My profile</h2><div class="panel" style="max-width:480px">
      <p><b>Name:</b> ${esc(u.name)}</p><p><b>Voter ID:</b> ${esc(u.voterId)}</p><p><b>Email:</b> ${esc(u.email)}</p>
      <p><b>Status:</b> <span class="pill ${u.status}">${u.status}</span></p>
      <p class="muted" style="margin-top:.6rem">Only you can see these details. The admin sees them masked.</p></div>`;
  }

  render();
  setInterval(() => { if (!$('#modal-root').innerHTML) render(); }, 5000);
  window.addEventListener('storage', () => { if (!$('#modal-root').innerHTML) render(); });
}

/* =====================================================================
   PAGE: ADMIN MODULE  (admin.html)
   ===================================================================== */
function initAdmin() {
  const s = Session.get();
  if (!s || s.role !== 'admin') { location.href = 'index.html'; return; }
  $('#who-name').textContent = ADMIN.name;

  const renderers = { overview: renderOverview, voters: renderVoters, elections: renderElections, results: renderResults, audit: renderAudit };
  const render = () => renderers[activeSec()]();
  setupNav(render);

  /* ----- live overview / monitoring ----- */
  function renderOverview() {
    const users = DB.get('users', []), els = DB.get('elections', []), ballots = DB.get('ballots', []);
    const count = st => users.filter(u => u.status === st).length;
    let html = `<div class="section-head"><div><h2><span class="live-dot"></span>Live overview</h2><p class="muted">Refreshes automatically. Updated ${new Date().toLocaleTimeString()}</p></div></div>
      <div class="stats">
        <div class="stat"><b>${users.length}</b><span>Registered voters</span></div>
        <div class="stat"><b>${count('pending')}</b><span>Awaiting approval</span></div>
        <div class="stat"><b>${els.filter(e => statusOf(e) === 'active').length}</b><span>Elections open now</span></div>
        <div class="stat"><b>${ballots.length}</b><span>Ballots cast</span></div>
      </div><h3>Turnout by election</h3>`;
    const eligible = count('approved');
    html += els.length ? '<div class="cards">' + els.map(el => {
      const t = tally(el).total, pct = eligible ? Math.min(100, Math.round(t * 100 / eligible)) : 0, st = statusOf(el);
      return `<article class="card"><div><span class="pill ${st}">${st}</span></div><h3>${esc(el.title)}</h3>
        <div class="bar"><i style="width:${pct}%"></i></div><p class="muted">${t} of ${eligible} approved voters (${pct}%)</p></article>`;
    }).join('') + '</div>' : '<div class="panel"><p class="muted">No elections yet. Create one under Election schedule.</p></div>';
    $('#sec-overview').innerHTML = html;
  }

  /* ----- voters (details masked) ----- */
  function renderVoters() {
    const users = DB.get('users', []);
    $('#sec-voters').innerHTML = `<h2>Voter registration</h2><p class="muted">Personal details are masked. Approve only voters you can verify through your own records.</p>
      <div class="panel table-wrap">${users.length ? `<table><thead><tr><th>Voter ID</th><th>Name</th><th>Email</th><th>Status</th><th>Actions</th></tr></thead><tbody>${users.map(u => `
        <tr><td class="mono">${esc(maskId(u.voterId))}</td><td>${esc(maskName(u.name))}</td><td>${esc(maskEmail(u.email))}</td>
        <td><span class="pill ${u.status}">${u.status}</span></td>
        <td>${u.status !== 'approved' ? `<button class="btn ok small" data-act="approved" data-id="${u.id}">Approve</button> ` : ''}
        ${u.status !== 'rejected' ? `<button class="btn secondary small" data-act="rejected" data-id="${u.id}">Reject</button> ` : ''}
        <button class="btn danger small" data-del="${u.id}">Remove</button></td></tr>`).join('')}</tbody></table>` : '<p class="muted">No voters have registered yet.</p>'}</div>`;
    $$('[data-act]').forEach(b => b.onclick = () => {
      const us = DB.get('users', []), u = us.find(x => x.id === b.dataset.id);
      u.status = b.dataset.act; DB.set('users', us);
      logAudit('admin', `Voter ${maskId(u.voterId)} marked ${u.status}`); toast('Voter ' + u.status + '.'); renderVoters();
    });
    $$('[data-del]').forEach(b => b.onclick = () => confirmBox('Remove voter', 'This deletes the registration. Ballots they already cast stay in the count.', 'Remove', () => {
      let us = DB.get('users', []); const u = us.find(x => x.id === b.dataset.del);
      DB.set('users', us.filter(x => x.id !== u.id));
      logAudit('admin', `Voter ${maskId(u.voterId)} removed`); renderVoters();
    }, true));
  }

  /* ----- elections ----- */
  function renderElections() {
    const els = DB.get('elections', []);
    $('#sec-elections').innerHTML = `<h2>Election schedule</h2>
      <form class="panel" id="ef"><h3 style="margin-bottom:.8rem">Create an election</h3>
        <div class="field"><label for="e-title">Title</label><input id="e-title" required></div>
        <div class="field"><label for="e-desc">Description</label><textarea id="e-desc" rows="2"></textarea></div>
        <div class="field-row"><div class="field"><label for="e-start">Opens</label><input id="e-start" type="datetime-local" required></div>
        <div class="field"><label for="e-end">Closes</label><input id="e-end" type="datetime-local" required></div></div>
        <div class="field"><label for="e-cands">Candidates or options (one per line, at least 2)</label><textarea id="e-cands" rows="4" required></textarea></div>
        <p class="error" id="e-err"></p><button class="btn">Schedule election</button></form>
      <div class="cards">${els.map(el => {
        const st = statusOf(el);
        return `<article class="card"><div><span class="pill ${st}">${st}</span></div><h3>${esc(el.title)}</h3>
          <p class="muted">${fmt(el.start)} to ${fmt(el.end)}</p><p class="muted">${el.candidates.length} options</p>
          <div class="actions">${st === 'active' ? `<button class="btn secondary small" data-end="${el.id}">End now</button>` : ''}
          ${st === 'upcoming' ? `<button class="btn secondary small" data-open="${el.id}">Open now</button>` : ''}
          <button class="btn danger small" data-delel="${el.id}">Delete</button></div></article>`;
      }).join('')}</div>`;
    $('#ef').onsubmit = e => {
      e.preventDefault();
      const title = $('#e-title').value.trim(), start = new Date($('#e-start').value).getTime(), end = new Date($('#e-end').value).getTime();
      const names = [...new Set($('#e-cands').value.split('\n').map(x => x.trim()).filter(Boolean))];
      const err = m => $('#e-err').textContent = m;
      if (!title || isNaN(start) || isNaN(end)) return err('Enter a title and both dates.');
      if (end <= start) return err('The closing time must be after the opening time.');
      if (names.length < 2) return err('Add at least two candidates or options.');
      const cands = names.map((n, i) => ({ id: 'c' + (i + 1), name: n }));
      cands.push({ id: 'nota', name: 'None of the above' });
      const all = DB.get('elections', []);
      all.push({ id: uid(), title, description: $('#e-desc').value.trim(), start, end, published: false, candidates: cands });
      DB.set('elections', all); logAudit('admin', `Election "${title}" scheduled`); toast('Election scheduled.'); renderElections();
    };
    const change = (id, fn, msg) => { const all = DB.get('elections', []); const el = all.find(x => x.id === id); fn(el); DB.set('elections', all); logAudit('admin', msg(el)); renderElections(); };
    $$('[data-end]').forEach(b => b.onclick = () => confirmBox('End election now', 'Voting closes immediately for everyone.', 'End election', () => change(b.dataset.end, el => el.end = Date.now(), el => `Election "${el.title}" ended early`), true));
    $$('[data-open]').forEach(b => b.onclick = () => change(b.dataset.open, el => { el.start = Date.now(); if (el.end <= el.start) el.end = el.start + 864e5; }, el => `Election "${el.title}" opened early`));
    $$('[data-delel]').forEach(b => b.onclick = () => confirmBox('Delete election', 'This also deletes every ballot cast in it.', 'Delete', () => {
      const all = DB.get('elections', []), el = all.find(x => x.id === b.dataset.delel);
      DB.set('elections', all.filter(x => x.id !== el.id));
      DB.set('ballots', DB.get('ballots', []).filter(x => x.electionId !== el.id));
      const v = DB.get('voted', {}); delete v[el.id]; DB.set('voted', v);
      logAudit('admin', `Election "${el.title}" deleted`); renderElections();
    }, true));
  }

  /* ----- results ----- */
  function renderResults() {
    const els = DB.get('elections', []);
    $('#sec-results').innerHTML = `<h2>Results</h2><p class="muted">Counts stay hidden while an election is open, so nobody can see a running tally.</p>` +
      (els.length ? els.map(el => {
        const st = statusOf(el);
        return `<div class="panel" style="margin-bottom:1rem"><div class="section-head"><h3>${esc(el.title)} <span class="pill ${st}">${st}</span></h3>
          ${st === 'closed' ? `<button class="btn ${el.published ? 'secondary' : ''} small" data-pub="${el.id}">${el.published ? 'Hide results from voters' : 'Announce results'}</button>` : ''}</div>
          ${st === 'closed' ? resultsHTML(el) + (el.published ? '<p class="muted">Results are visible to voters.</p>' : '') : `<p class="muted">${tally(el).total} ballots so far. Results unlock when the election closes.</p>`}</div>`;
      }).join('') : '<div class="panel"><p class="muted">No elections yet.</p></div>');
    $$('[data-pub]').forEach(b => b.onclick = () => {
      const all = DB.get('elections', []), el = all.find(x => x.id === b.dataset.pub);
      el.published = !el.published; DB.set('elections', all);
      logAudit('admin', `Results for "${el.title}" ${el.published ? 'announced' : 'hidden'}`); renderResults();
    });
  }

  /* ----- audit trail ----- */
  function renderAudit() {
    const audit = DB.get('audit', []).slice().reverse(), v = verifyAudit();
    $('#sec-audit').innerHTML = `<div class="section-head"><div><h2>Audit trail</h2>
      <p class="muted">Each entry includes a hash of the one before it, so edits to history are detectable.</p></div>
      <button class="btn" id="vchain">Verify integrity</button></div><p id="chain-out"></p>
      <div class="panel table-wrap"><table><thead><tr><th>#</th><th>Time</th><th>Actor</th><th>Action</th><th>Hash</th></tr></thead><tbody>
      ${audit.map(e => `<tr><td>${e.n}</td><td>${fmt(e.ts)}</td><td>${esc(e.actor)}</td><td>${esc(e.action)}</td><td class="mono">${e.hash}</td></tr>`).join('')}</tbody></table></div>`;
    $('#vchain').onclick = () => {
      const r = verifyAudit();
      $('#chain-out').innerHTML = r.ok ? `<span class="pill approved">Chain intact: ${r.count} entries verified</span>` : `<span class="pill rejected">Tampering detected at entry #${r.at}</span>`;
    };
  }

  render();
  setInterval(() => { if (!$('#modal-root').innerHTML && ['overview', 'results'].includes(activeSec())) render(); }, 3000);
  window.addEventListener('storage', () => { if (!$('#modal-root').innerHTML && !['elections', 'audit'].includes(activeSec())) render(); });
}

/* ---------- bootstrap ---------- */
seed();
const page = document.body.dataset.page;
if (page === 'auth') initAuth();
else if (page === 'user') initUser();
else if (page === 'admin') initAdmin();
