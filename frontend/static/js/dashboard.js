/* ═══════════════════════════════════════════════════════════════════
   Zero-Trust WireGuard VPN Control Plane — SPA Frontend
   Security: JWT stored in httpOnly, SameSite=strict cookies (design §5.2 / §7).
     - Browser sends cookies automatically on every same-origin request.
     - JavaScript cannot read httpOnly cookies → XSS cannot steal tokens.
     - accessToken kept in memory ONLY for decoding user info (username/role)
       at login time; it is never sent as an Authorization header.
   Design: terminal aesthetic ported from claude.ai/design prototype.
═══════════════════════════════════════════════════════════════════ */

'use strict';

// ── In-memory state — NOT used for auth (cookies handle that) ────
let accessToken  = null;   // kept only to decode username/role from JWT payload
let mfaToken     = null;
let setupToken   = null;   // first login only: opens the MFA setup step
let currentUser  = null;   // { username, role }

const API = '/api/v1';

// ── API helper ──────────────────────────────────────────────────
// credentials: 'include' tells the browser to send the httpOnly auth cookie
// automatically.  We never put the token in an Authorization header here —
// the cookie is the sole auth mechanism for browser sessions (design §5.2).
async function api(path, method = 'GET', body = null) {
  const hdrs = { 'Content-Type': 'application/json' };
  const opts = { method, headers: hdrs, credentials: 'include' };
  if (body) opts.body = JSON.stringify(body);

  let res = await fetch(`${API}${path}`, opts);

  if (res.status === 401) {
    const refreshed = await tryRefresh();
    if (refreshed) {
      // Cookie was rotated by tryRefresh — retry with the new cookie
      res = await fetch(`${API}${path}`, opts);
    } else {
      logout();
      throw new Error('Session expired — please log in again.');
    }
  }

  if (res.status === 204) return null;

  if (!res.ok) {
    let detail = `HTTP ${res.status}`;
    try {
      const body = await res.json();
      const d = body.detail;
      if (typeof d === 'string') {
        detail = d;
      } else if (Array.isArray(d)) {
        // FastAPI validation errors: detail is [{loc, msg, type}, ...]
        detail = d.map(item => item.msg || JSON.stringify(item)).join('; ');
      } else if (d != null) {
        detail = JSON.stringify(d);
      }
    } catch {}
    throw new Error(detail);
  }

  return res.json();
}

async function tryRefresh() {
  // The refresh_token httpOnly cookie is sent automatically by credentials: 'include'.
  // No need to read or send it from JavaScript — that's the whole point.
  try {
    const res = await fetch(`${API}/auth/refresh`, {
      method: 'POST',
      credentials: 'include',
    });
    if (!res.ok) return false;
    const d = await res.json();
    // Update in-memory accessToken so extractUser() stays accurate after refresh
    if (d.access_token) accessToken = d.access_token;
    return true;
  } catch { return false; }
}

// ── Auth flow ───────────────────────────────────────────────────
async function handleLogin() {
  const username = document.getElementById('login-username').value.trim();
  const password = document.getElementById('login-password').value;
  clearLoginErr();

  if (!username || !password) {
    showLoginErr('Please enter username and password.');
    return;
  }

  const btn = document.getElementById('login-btn');
  btn.disabled = true;
  btn.textContent = 'Signing in…';

  try {
    const res = await fetch(`${API}/auth/login`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',   // receive httpOnly auth cookies from server
      body: JSON.stringify({ username, password }),
    });
    const d = await res.json();

    if (!res.ok) {
      showLoginErr(d.detail || 'Login failed.');
      return;
    }

    if (d.mfa_setup_required) {
      setupToken = d.setup_token;
      await startSetup();
    } else {
      mfaToken = d.mfa_token;
      showLoginStep('login-step2');
      document.getElementById('mfa-code').focus();
    }
  } catch {
    showLoginErr('Connection error — is the server running?');
  } finally {
    btn.disabled  = false;
    btn.textContent = 'Sign In →';
  }
}

// Show one part of the login box: password, one-time code or first-time setup
function showLoginStep(id) {
  ['login-step1', 'login-step2', 'login-setup'].forEach(step =>
    document.getElementById(step).classList.toggle('d-none', step !== id));
}

// First login: MFA is required, so fetch a QR code before the dashboard opens
async function startSetup() {
  const res = await fetch(`${API}/auth/mfa/setup`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    credentials: 'include',
    body: JSON.stringify({ setup_token: setupToken }),
  });
  const d = await res.json();
  if (!res.ok) {
    showLoginErr(d.detail || 'Could not start MFA setup.');
    return;
  }

  const img = document.createElement('img');
  img.src = `data:image/png;base64,${d.qr_code}`;
  img.alt = 'QR code for your authenticator app';
  document.getElementById('setup-qr').replaceChildren(img);
  document.getElementById('setup-key').textContent = d.secret.match(/.{1,4}/g).join(' ');
  showLoginStep('login-setup');
  document.getElementById('setup-code').focus();
}

// MFA turns on only after a correct code, so a failed scan can't lock anyone out
async function handleSetup() {
  const code = document.getElementById('setup-code').value.trim();
  clearLoginErr();

  if (!/^\d{6}$/.test(code)) {
    showLoginErr('Enter the 6-digit code from your authenticator app.');
    return;
  }

  const btn = document.getElementById('setup-btn');
  btn.disabled    = true;
  btn.textContent = 'Checking…';

  try {
    const res = await fetch(`${API}/auth/mfa/setup/confirm`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',   // receive httpOnly auth cookies from server
      body: JSON.stringify({ setup_token: setupToken, totp_code: code }),
    });
    const d = await res.json();

    if (!res.ok) {
      showLoginErr(d.detail || 'MFA setup failed.');
      return;
    }

    accessToken = d.access_token;   // for user-info decoding only — NOT for auth
    extractUser(d.access_token, null);
    clearSetup();
    showDashboard();
  } catch {
    showLoginErr('Connection error.');
  } finally {
    btn.disabled    = false;
    btn.textContent = 'Turn On and Sign In →';
  }
}

// Drop the secret from the page once it is no longer needed
function clearSetup() {
  setupToken = null;
  document.getElementById('setup-qr').replaceChildren();
  document.getElementById('setup-key').textContent = '';
  document.getElementById('setup-code').value = '';
}

async function handleMFA() {
  const code = document.getElementById('mfa-code').value.trim();
  clearLoginErr();

  if (!code || code.length !== 6) {
    showLoginErr('Enter a 6-digit authenticator code.');
    return;
  }

  const btn = document.getElementById('mfa-btn');
  btn.disabled    = true;
  btn.textContent = 'Verifying…';

  try {
    const res = await fetch(`${API}/auth/mfa/verify`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      credentials: 'include',   // receive httpOnly auth cookies from server
      body: JSON.stringify({ mfa_token: mfaToken, totp_code: code }),
    });
    const d = await res.json();

    if (!res.ok) {
      showLoginErr(d.detail || 'MFA verification failed.');
      return;
    }

    // Keep access_token in memory only for user-info decoding — NOT for auth
    accessToken = d.access_token;
    mfaToken    = null;
    extractUser(d.access_token, null);
    showDashboard();
  } catch {
    showLoginErr('Connection error.');
  } finally {
    btn.disabled    = false;
    btn.textContent = 'Verify →';
  }
}

function extractUser(token, fallbackUsername) {
  try {
    const payload = JSON.parse(atob(token.split('.')[1]));
    currentUser = { username: payload.sub || fallbackUsername || 'admin', role: payload.role || 'admin' };
  } catch {
    currentUser = { username: fallbackUsername || 'admin', role: 'admin' };
  }
}

function showLoginErr(msg) {
  const el = document.getElementById('login-error');
  el.textContent = msg;
  el.classList.remove('d-none');
}
function clearLoginErr() {
  document.getElementById('login-error').classList.add('d-none');
}

function showDashboard() {
  document.getElementById('login-screen').classList.add('d-none');
  document.getElementById('dashboard-screen').classList.remove('d-none');

  const u = currentUser?.username || 'admin';
  const r = currentUser?.role    || 'admin';

  document.getElementById('sb-user').textContent  = u;
  document.getElementById('tb-username').textContent = u;
  document.getElementById('tb-av').textContent    = u[0]?.toUpperCase() || 'A';

  const roleEl     = document.getElementById('tb-role');
  roleEl.textContent = r === 'super_admin' ? 'super_admin' : r;
  roleEl.className   = 'role ' + (r === 'super_admin' ? 'sa' : r === 'admin' ? 'ad' : 'vi');

  // Show Users nav and Admin section label only for super_admin
  const isSuper = r === 'super_admin';
  const usersNav  = document.getElementById('sb-nav-users');
  const adminSect = document.getElementById('sb-section-admin');
  if (usersNav)  { usersNav.classList.toggle('d-none', !isSuper); }
  if (adminSect) { adminSect.style.display = isSuper ? '' : 'none'; }

  navigate('overview');
}

function logout() {
  // POST /auth/logout with credentials: 'include' so the server receives the
  // httpOnly cookie, blacklists it in Redis, and clears both auth cookies.
  fetch(`${API}/auth/logout`, {
    method:      'POST',
    credentials: 'include',
  }).catch(() => {});
  accessToken = mfaToken = currentUser = null;
  _usersData    = [];
  _usersFilter  = 'all';

  document.getElementById('dashboard-screen').classList.add('d-none');
  document.getElementById('login-screen').classList.remove('d-none');
  showLoginStep('login-step1');
  clearSetup();
  document.getElementById('login-username').value = '';
  document.getElementById('login-password').value = '';
  document.getElementById('mfa-code').value = '';
  clearLoginErr();
}

// ── Router ──────────────────────────────────────────────────────
let currentPage  = 'overview';
let _peersSearch = '';

function navigate(page) {
  currentPage  = page;
  _peersSearch = '';

  document.querySelectorAll('.sb-item').forEach(el =>
    el.classList.toggle('on', el.dataset.page === page));
  document.getElementById('tb-cur-page').textContent = page;
  document.getElementById('tb-search').value = '';

  closeDrawer();
  document.getElementById('page-content').innerHTML =
    `<div class="empty-cell">Loading…</div>`;

  switch (page) {
    case 'overview':  renderOverview();    break;
    case 'peers':     renderPeers('all');  break;
    case 'wireguard': renderWireGuard();   break;
    case 'audit':     renderAudit('all');  break;
    case 'users':     renderUsers();       break;
    case 'settings':  renderSettings();    break;
  }
}

// ── Overview page ────────────────────────────────────────────────
async function renderOverview() {
  const [r1, r2, r3, r4] = await Promise.allSettled([
    api('/peers/?limit=1'),
    api('/peers/?status_filter=active&limit=1'),
    api('/peers/ipam/stats'),
    api('/audit/logs?limit=8'),
  ]);

  const total  = r1.status === 'fulfilled' ? (r1.value?.total ?? 0)  : '—';
  const active = r2.status === 'fulfilled' ? (r2.value?.total ?? 0)  : '—';
  const avail  = r3.status === 'fulfilled' ? (r3.value?.available ?? '—') : '—';
  const subnet = r3.status === 'fulfilled' ? (r3.value?.subnet ?? '')     : '';
  const logs   = r4.status === 'fulfilled' ? (r4.value ?? [])             : [];

  // Sidebar badge
  if (typeof total === 'number')
    document.getElementById('sb-ct-peers').textContent = total;
  document.getElementById('sb-ct-audit').textContent = logs.length;

  document.getElementById('page-content').innerHTML = `
    <div class="anim">
      <div class="pg-head">
        <div>
          <div class="pg-title">Overview</div>
          <div class="pg-sub">Zero-Trust WireGuard VPN — system health snapshot</div>
        </div>
        <div class="btns">
          <button class="btn" onclick="navigate('peers')">Manage Peers</button>
          <button class="btn prim" onclick="showAddPeerModal()">+ Add Peer</button>
        </div>
      </div>

      <div class="stat-grid">
        <div class="stat">
          <div class="stat-lbl">Active Peers</div>
          <div class="stat-val">${active}</div>
          <div class="stat-foot">of <span class="hl">${total}</span> enrolled</div>
        </div>
        <div class="stat">
          <div class="stat-lbl">Total Peers</div>
          <div class="stat-val">${total}</div>
          <div class="stat-foot">devices in directory</div>
        </div>
        <div class="stat">
          <div class="stat-lbl">Available IPs</div>
          <div class="stat-val">${avail}</div>
          <div class="stat-foot">${esc(subnet) || 'in pool'}</div>
        </div>
        <div class="stat">
          <div class="stat-lbl">Audit Chain</div>
          <div class="stat-val" style="font-size:16px;margin-top:10px" id="ov-chain-val">
            <span style="color:var(--t2)">checking…</span>
          </div>
          <div class="stat-foot"><span class="hl">${logs.length}</span> recent events</div>
        </div>
      </div>

      <div class="two-col">
        <!-- Recent audit events -->
        <div class="panel">
          <div class="panel-h">
            <span class="panel-title">Recent Events</span>
            <button class="btn" onclick="navigate('audit')">View All →</button>
          </div>
          ${logs.length === 0
            ? `<div class="empty-cell">No audit events yet.</div>`
            : logs.map(l => `
              <div class="audit-row" onclick="navigate('audit')">
                <span style="color:var(--t2);font-size:10px">${fmtShort(l.created_at)}</span>
                <span class="sev ${sevCls(l.severity)}">${l.severity.slice(0,4)}</span>
                <span style="overflow:hidden;text-overflow:ellipsis;max-width:280px;color:var(--t1)">${esc(l.description)}</span>
                <span style="color:var(--t2)">${esc(l.actor_username || 'system')}</span>
                <span></span>
              </div>`).join('')}
        </div>

        <!-- WG quick status -->
        <div class="panel">
          <div class="panel-h">
            <span class="panel-title">Interface Status</span>
            <button class="btn" onclick="navigate('wireguard')">WireGuard →</button>
          </div>
          <div class="panel-body">
            <div class="kv-grid" id="ov-kv">
              <span class="kv-k">Interface</span>
              <span class="kv-v mono">wg0</span>
              <span class="kv-k">Status</span>
              <span class="kv-v"><span style="color:var(--t2)">loading…</span></span>
              <span class="kv-k">Listen Port</span>
              <span class="kv-v mono">—</span>
              <span class="kv-k">Subnet</span>
              <span class="kv-v mono">${esc(subnet) || '—'}</span>
              <span class="kv-k">WG Peers</span>
              <span class="kv-v">—</span>
            </div>
          </div>
        </div>
      </div>
    </div>`;

  // Async: load WG status + audit verify in background
  Promise.allSettled([
    api('/wireguard/status'),
    api('/audit/verify'),
  ]).then(([wgR, avR]) => {
    // WireGuard quick panel
    const wg = wgR.value;
    if (wg) {
      const st = wg.status || 'unknown';
      document.getElementById('ov-kv').innerHTML = `
        <span class="kv-k">Interface</span>
        <span class="kv-v mono">${esc(wg.interface || 'wg0')}</span>
        <span class="kv-k">Status</span>
        <span class="kv-v">${chipHtml(st === 'active' ? 'active' : 'pending')}</span>
        <span class="kv-k">Listen Port</span>
        <span class="kv-v mono">${wg.listen_port ?? '51820'}</span>
        <span class="kv-k">Subnet</span>
        <span class="kv-v mono">${esc(subnet) || '—'}</span>
        <span class="kv-k">WG Peers</span>
        <span class="kv-v">${wg.peer_count ?? (wg.peers?.length ?? 0)}</span>`;

      // Sidebar health indicators
      const dot = document.getElementById('wg-health-dot');
      const txt = document.getElementById('wg-health-txt');
      document.getElementById('sb-iface-status').textContent = st;
      document.getElementById('sb-ct-wg').textContent = wg.peer_count ?? 0;
      if (dot && txt) {
        dot.style.background = st === 'active' ? 'var(--ok)' : 'var(--warn)';
        txt.style.color      = st === 'active' ? 'var(--ok)' : 'var(--warn)';
        txt.textContent      = st;
      }
    }

    // Audit chain
    const av = avR.value;
    const chainEl = document.getElementById('ov-chain-val');
    if (chainEl && av != null) {
      if (av.valid) {
        chainEl.innerHTML = `<span style="color:var(--ok)">✓ intact</span>`;
      } else {
        chainEl.innerHTML = `<span style="color:var(--err)">✗ tampered</span>`;
      }
    } else if (chainEl) {
      chainEl.innerHTML = `<span style="color:var(--t2)">—</span>`;
    }
  });
}

// ── Peers page ───────────────────────────────────────────────────
let _peersFilter = 'all';
let _peersData   = [];

async function renderPeers(filter) {
  _peersFilter = filter;

  let endpoint = '/peers/?limit=100';
  if (filter !== 'all') endpoint += `&status_filter=${encodeURIComponent(filter)}`;

  let peers = [];
  try {
    const d = await api(endpoint);
    peers = d?.peers ?? [];
    _peersData = peers;
    document.getElementById('sb-ct-peers').textContent = d?.total ?? peers.length;
  } catch (e) {
    document.getElementById('page-content').innerHTML =
      `<div class="empty-cell" style="color:var(--err)">Failed to load peers: ${esc(e.message)}</div>`;
    return;
  }

  // Client-side search filter
  const sq = _peersSearch.toLowerCase();
  let visible = sq
    ? peers.filter(p =>
        p.name.toLowerCase().includes(sq) ||
        (p.assigned_ip || '').includes(sq) ||
        p.public_key.toLowerCase().includes(sq))
    : peers;

  // Only show stable/meaningful states in the filter bar.
  // pending_validation and ip_assigned are transient provisioning states
  // (milliseconds long in normal operation) — no value surfacing them.
  const statusFilters = ['all', 'active', 'key_rotation_pending', 'suspended', 'revoked'];

  document.getElementById('page-content').innerHTML = `
    <div class="anim">
      <div class="pg-head">
        <div>
          <div class="pg-title">Peers</div>
          <div class="pg-sub">Manage WireGuard VPN peer access and identities</div>
        </div>
        <button class="btn prim" onclick="showAddPeerModal()">+ Add Peer</button>
      </div>

      <div class="panel">
        <div class="filter-bar">
          ${statusFilters.map(f => {
            const labels = {
              all: 'All', active: 'Active',
              key_rotation_pending: '⟳ Rotating Key',
              suspended: 'Suspended', revoked: 'Revoked'
            };
            return `<button class="filter-btn ${_peersFilter === f ? 'on' : ''}"
                    onclick="renderPeers('${f}')">${labels[f] || f.replace(/_/g,' ')}</button>`;
          }).join('')}
          <div style="flex:1"></div>
          <span style="font-size:10px;color:var(--t2)">
            ${visible.length} peer${visible.length !== 1 ? 's' : ''}
          </span>
        </div>

        <div class="tbl-wrap">
          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Public Key</th>
                <th>Assigned IP</th>
                <th>Status</th>
                <th>Created</th>
                <th></th>
              </tr>
            </thead>
            <tbody>
              ${visible.length === 0
                ? `<tr><td colspan="6" class="empty-cell">
                    No peers${filter !== 'all' ? ` with status "${filter.replace(/_/g,' ')}"` : ''}
                    ${sq ? ` matching "${esc(sq)}"` : ''}.
                   </td></tr>`
                : visible.map(p => `
                  <tr onclick="openDrawer('${esc(p.id)}')">
                    <td style="color:var(--t0);font-weight:500">${esc(p.name)}</td>
                    <td>
                      <span class="mono" style="font-size:10px;color:var(--t2)"
                            title="${esc(p.public_key)}">${fmtKey(p.public_key)}</span>
                    </td>
                    <td>
                      <span class="mono" style="color:var(--t1)">${esc(p.assigned_ip || '—')}</span>
                    </td>
                    <td>${chipHtml(p.status)}</td>
                    <td style="color:var(--t2)">${fmtShort(p.created_at)}</td>
                    <td style="text-align:right;position:relative;overflow:visible">
                      <button class="btn" style="padding:2px 8px"
                              onclick="event.stopPropagation();toggleCtx(event,'${esc(p.id)}','${esc(p.status)}','${esc(p.name)}')">
                        ⋮
                      </button>
                      <div id="ctx-${esc(p.id)}" class="ctx-menu d-none"></div>
                    </td>
                  </tr>`).join('')}
            </tbody>
          </table>
        </div>

        ${visible.length > 0 ? `
        <div class="tbl-foot">
          <span>${visible.length} result${visible.length !== 1 ? 's' : ''}</span>
          <span style="color:var(--t2)">click a row to inspect</span>
        </div>` : ''}
      </div>
    </div>`;
}

function toggleCtx(e, peerId, status, peerName) {
  e.stopPropagation();
  // Close all other context menus
  document.querySelectorAll('.ctx-menu').forEach(m => {
    if (m.id !== `ctx-${peerId}`) m.classList.add('d-none');
  });
  const menu = document.getElementById(`ctx-${peerId}`);
  if (!menu) return;

  if (menu.classList.contains('d-none')) {
    const items = [];
    items.push(`<button class="ctx-item" onclick="openDrawer('${peerId}')">View Details</button>`);
    items.push(`<div class="ctx-sep"></div>`);
    if (status === 'active') {
      items.push(`<button class="ctx-item" onclick="suspendPeer('${peerId}')">Suspend</button>`);
      items.push(`<button class="ctx-item" onclick="showRotateKeyModal('${peerId}')">⟳ Rotate Key</button>`);
    }
    if (status === 'key_rotation_pending') {
      items.push(`<button class="ctx-item prim" onclick="confirmRotation('${peerId}')">✓ Confirm Rotation</button>`);
    }
    if (status === 'suspended') {
      items.push(`<button class="ctx-item" onclick="restorePeer('${peerId}')">Restore</button>`);
    }
    if (status !== 'revoked') {
      items.push(`<button class="ctx-item dng" onclick="revokePeer('${peerId}','${(peerName||peerId).replace(/'/g,"\\'")}')">Revoke Access</button>`);
    }
    menu.innerHTML = items.join('');
    menu.classList.remove('d-none');
  } else {
    menu.classList.add('d-none');
  }
}

// Close context menus on outside click
document.addEventListener('click', () => {
  document.querySelectorAll('.ctx-menu').forEach(m => m.classList.add('d-none'));
});

async function openDrawer(peerId) {
  // Use cached data first, fall back to individual API call
  let peer = _peersData.find(p => p.id === peerId);
  if (!peer) {
    try { peer = await api(`/peers/${peerId}`); }
    catch (e) {
      console.error('Failed to fetch peer:', e);
      return;
    }
  }

  document.getElementById('drawer-peer-name').textContent = peer.name;
  document.getElementById('drawer-peer-id').textContent   = peer.id;
  document.getElementById('drawer-status-wrap').innerHTML = chipHtml(peer.status);

  const ipSnippet = peer.assigned_ip
    ? `<div>
        <div class="sec-lbl">Client Config Snippet</div>
        <div class="code-block" style="font-size:9px">[Peer]
# Server public key goes here
AllowedIPs = ${esc(peer.assigned_ip)}/32
Endpoint   = vpn.example.com:51820
PersistentKeepalive = 25</div>
      </div>`
    : '';

  // Key rotation banner — shown only when rotation is in progress
  const rotationBanner = peer.status === 'key_rotation_pending' ? `
    <div style="background:rgba(255,170,0,0.08);border:1px solid rgba(255,170,0,0.3);
                border-radius:6px;padding:10px 14px;margin-bottom:8px">
      <div style="color:#ffaa00;font-size:11px;font-weight:600;margin-bottom:6px">
        ⟳ Key Rotation In Progress
      </div>
      <div style="font-size:10px;color:var(--t1);line-height:1.5">
        Old key remains active until
        <span class="mono" style="color:var(--t0)">${peer.key_rotation_deadline ? fmt(peer.key_rotation_deadline) : '—'}</span>.
        Client should reconnect with the new key, then click
        <strong>Confirm Rotation</strong> to evict the old key immediately.
      </div>
      ${peer.previous_public_key ? `
      <div style="margin-top:8px">
        <div style="font-size:9px;color:var(--t2);margin-bottom:2px">Old key (still active):</div>
        <div class="mono" style="font-size:9px;color:#ffaa00;word-break:break-all">
          ${esc(peer.previous_public_key)}</div>
      </div>` : ''}
    </div>` : '';

  document.getElementById('drawer-body').innerHTML = `
    ${rotationBanner}
    <div>
      <div class="sec-lbl">Peer Details</div>
      <div class="kv-grid">
        <span class="kv-k">Name</span>
        <span class="kv-v">${esc(peer.name)}</span>
        <span class="kv-k">Assigned IP</span>
        <span class="kv-v mono">${esc(peer.assigned_ip || '—')}</span>
        <span class="kv-k">Status</span>
        ${chipHtml(peer.status)}
        <span class="kv-k">Created</span>
        <span class="kv-v">${fmt(peer.created_at)}</span>
        <span class="kv-k">Updated</span>
        <span class="kv-v">${fmt(peer.updated_at)}</span>
        <span class="kv-k">Description</span>
        <span class="kv-v" style="${peer.description ? '' : 'color:var(--t2)'}">
          ${peer.description ? esc(peer.description) : '—'}
        </span>
      </div>
    </div>

    <div>
      <div class="sec-lbl">Active Public Key</div>
      <div class="code-block" style="font-size:9px;word-break:break-all;white-space:pre-wrap;line-height:1.5">
${esc(peer.public_key)}</div>
    </div>

    ${ipSnippet}`;

  // Action buttons based on peer status
  const btns = [];
  if (peer.status === 'active') {
    btns.push(`<button class="btn" onclick="showRotateKeyModal('${peer.id}')">⟳ Rotate Key</button>`);
    btns.push(`<button class="btn" onclick="suspendPeer('${peer.id}')">Suspend</button>`);
  }
  if (peer.status === 'key_rotation_pending') {
    btns.push(`<button class="btn prim" onclick="confirmRotation('${peer.id}')">✓ Confirm Rotation</button>`);
  }
  if (peer.status === 'suspended') {
    btns.push(`<button class="btn prim" onclick="restorePeer('${peer.id}')">Restore</button>`);
  }
  if (peer.status !== 'revoked' && peer.status !== 'archived') {
    btns.push(`<button class="btn dng" onclick="revokePeer('${peer.id}','${(peer.name||peer.id).replace(/'/g,"\\'")}')">Revoke</button>`);
  }
  document.getElementById('drawer-footer').innerHTML =
    `<div class="btns">${btns.join('') || '<span style="font-size:10px;color:var(--t2)">No actions available.</span>'}</div>`;

  document.getElementById('peer-drawer').classList.remove('d-none');
  document.getElementById('drawer-mask').classList.remove('d-none');
}

function closeDrawer() {
  document.getElementById('peer-drawer').classList.add('d-none');
  document.getElementById('drawer-mask').classList.add('d-none');
}

// ── WireGuard page ───────────────────────────────────────────────
async function renderWireGuard() {
  let d;
  try {
    d = await api('/wireguard/status');
  } catch (e) {
    document.getElementById('page-content').innerHTML =
      `<div class="empty-cell" style="color:var(--err)">
         Failed to load WireGuard status: ${esc(e.message)}
       </div>`;
    return;
  }

  const peers   = d?.peers ?? [];
  const st      = d?.status ?? 'unknown';
  const pubKey  = d?.public_key || '—';

  document.getElementById('sb-ct-wg').textContent = peers.length;
  document.getElementById('sb-iface-status').textContent = st;

  // Update sidebar health
  const hDot = document.getElementById('wg-health-dot');
  const hTxt = document.getElementById('wg-health-txt');
  if (hDot) hDot.style.background = st === 'active' ? 'var(--ok)' : 'var(--warn)';
  if (hTxt) { hTxt.textContent = st; hTxt.style.color = st === 'active' ? 'var(--ok)' : 'var(--warn)'; }

  document.getElementById('page-content').innerHTML = `
    <div class="anim">
      <div class="pg-head">
        <div>
          <div class="pg-title">WireGuard</div>
          <div class="pg-sub">Live kernel interface status and active sessions</div>
        </div>
        <button class="btn" onclick="renderWireGuard()">↻ Refresh</button>
      </div>

      <!-- Interface card -->
      <div class="panel" style="margin-bottom:16px">
        <div class="panel-h">
          <span class="panel-title">Interface — ${esc(d?.interface ?? 'wg0')}</span>
          ${chipHtml(st === 'active' ? 'active' : 'pending')}
        </div>
        <div class="panel-body">
          <div class="kv-grid">
            <span class="kv-k">Interface</span>
            <span class="kv-v mono">${esc(d?.interface ?? 'wg0')}</span>
            <span class="kv-k">Status</span>
            <span class="kv-v">${st}</span>
            <span class="kv-k">Listen Port</span>
            <span class="kv-v mono">${d?.listen_port ?? '51820'}</span>
            <span class="kv-k">Public Key</span>
            <span class="kv-v mono" style="font-size:9px;word-break:break-all">${esc(pubKey)}</span>
            <span class="kv-k">Connected</span>
            <span class="kv-v">${d?.peer_count ?? peers.length} peer${peers.length !== 1 ? 's' : ''}</span>
          </div>
        </div>
      </div>

      <!-- Live peer table -->
      <div class="panel">
        <div class="panel-h">
          <span class="panel-title">Active Sessions</span>
          <span style="font-size:10px;color:var(--t2)">${peers.length} active</span>
        </div>
        ${peers.length === 0
          ? `<div class="empty-cell">No peers connected on this interface.</div>`
          : `<div>
              <div class="wg-peer-hdr" style="font-size:9px;color:var(--t2);letter-spacing:.16em;text-transform:uppercase">
                <span>Public Key</span>
                <span>Allowed IPs</span>
                <span>Endpoint</span>
                <span>↓ Rx</span>
                <span>↑ Tx</span>
                <span>Last Handshake</span>
              </div>
              ${peers.map(p => `
                <div class="wg-peer">
                  <span class="mono" style="font-size:9px" title="${esc(p.public_key)}">${fmtKey(p.public_key)}</span>
                  <span class="mono" style="color:var(--t0)">${esc(p.allowed_ips || '—')}</span>
                  <span style="color:var(--t2)">${esc(p.endpoint || '—')}</span>
                  <span style="color:var(--ok)">${fmtBytes(p.transfer_rx)}</span>
                  <span style="color:var(--pend)">${fmtBytes(p.transfer_tx)}</span>
                  <span style="color:var(--t2)">
                    ${p.latest_handshake && p.latest_handshake !== '0'
                      ? fmtAgo(parseInt(p.latest_handshake))
                      : '—'}
                  </span>
                </div>`).join('')}
            </div>`}
      </div>
    </div>`;
}

// ── Audit page ───────────────────────────────────────────────────
let _auditFilter = 'all';
let _auditLogs   = [];
let _auditSel    = null;

async function renderAudit(filter) {
  _auditFilter = filter;

  let logs = [];
  try {
    const d = await api('/audit/logs?limit=200');
    logs = Array.isArray(d) ? d : [];
    _auditLogs = logs;
    document.getElementById('sb-ct-audit').textContent = logs.length;
  } catch (e) {
    document.getElementById('page-content').innerHTML =
      `<div class="empty-cell" style="color:var(--err)">Failed to load audit logs: ${esc(e.message)}</div>`;
    return;
  }

  const visible = filter === 'all' ? logs : logs.filter(l => l.severity === filter);
  const sevFilters = ['all', 'info', 'warning', 'critical'];

  // Build chain vis (last 20 entries, oldest→newest)
  const chainSample = logs.slice(0, 20).reverse();
  const chainNodes  = chainSample.map((_, i) =>
    `<span class="chain-node" title="Entry ${logs.length - 19 + i}"></span>`
    + (i < chainSample.length - 1 ? `<span class="chain-link"></span>` : '')
  ).join('');

  document.getElementById('page-content').innerHTML = `
    <div class="anim">
      <div class="pg-head">
        <div>
          <div class="pg-title">Audit Logs</div>
          <div class="pg-sub">Tamper-evident HMAC hash-chained event record</div>
        </div>
        <div style="display:flex;gap:8px">
          <button class="btn" onclick="downloadAudit('export')">Download log</button>
          <button class="btn" onclick="downloadAudit('checkpoints')">Download checkpoints</button>
          <button class="btn prim" onclick="verifyChain()">✓ Verify Chain</button>
        </div>
      </div>

      <!-- Hash chain visualizer -->
      <div class="panel" style="margin-bottom:16px">
        <div class="panel-h">
          <span class="panel-title">Hash Chain</span>
          <span id="chain-verify-badge" style="font-size:10px;color:var(--t2)">not verified</span>
        </div>
        <div class="panel-body" style="overflow-x:auto">
          <div class="chain-vis" id="chain-vis">
            ${chainNodes || '<span style="font-size:10px;color:var(--t2)">No entries yet.</span>'}
          </div>
          <div style="font-size:9px;color:var(--t2);margin-top:8px;letter-spacing:.04em">
            Each block = one audit entry · linked via HMAC-SHA256 · click "Verify Chain" to validate
          </div>
        </div>
        <div id="chain-result" class="d-none" style="padding:10px 14px;border-top:1px solid var(--b);font-size:11px"></div>
      </div>

      <!-- Split view -->
      <div class="two-col-even">
        <!-- Log list (left) -->
        <div class="panel">
          <div class="filter-bar">
            ${sevFilters.map(s => `
              <button class="filter-btn ${_auditFilter === s ? 'on' : ''}"
                      onclick="filterAudit('${s}')">
                ${s === 'all' ? 'All' : s}
              </button>`).join('')}
            <div style="flex:1"></div>
            <span style="font-size:10px;color:var(--t2)">${visible.length} event${visible.length !== 1 ? 's' : ''}</span>
          </div>
          <div id="audit-list" style="max-height:560px;overflow-y:auto">
            ${visible.length === 0
              ? `<div class="empty-cell">No events${filter !== 'all' ? ` with severity "${filter}"` : ''}.</div>`
              : visible.map(l => `
                <div class="audit-row ${_auditSel === String(l.id) ? 'on' : ''}"
                     id="al-${l.id}"
                     onclick="selectAudit('${l.id}')">
                  <span style="color:var(--t2);font-size:10px">${fmtShort(l.created_at)}</span>
                  <span class="sev ${sevCls(l.severity)}">${l.severity.slice(0,4)}</span>
                  <span style="overflow:hidden;text-overflow:ellipsis;color:var(--t1)">${esc(l.description)}</span>
                  <span style="color:var(--t2);font-size:10px">${esc(l.actor_username || 'system')}</span>
                  <span></span>
                </div>`).join('')}
          </div>
        </div>

        <!-- Detail panel (right) -->
        <div class="panel" id="audit-detail">
          <div class="panel-h"><span class="panel-title">Event Detail</span></div>
          <div class="panel-body" id="audit-detail-body">
            <div style="text-align:center;padding:40px 0;color:var(--t2);font-size:10px;letter-spacing:.1em">
              SELECT AN EVENT TO INSPECT
            </div>
          </div>
        </div>
      </div>
    </div>`;

  // Re-select previously selected entry if still visible
  if (_auditSel) selectAudit(_auditSel);
}

function filterAudit(sev) {
  _auditFilter = sev;
  renderAudit(sev);
}

function selectAudit(id) {
  _auditSel = String(id);
  const log = _auditLogs.find(l => String(l.id) === _auditSel);
  if (!log) return;

  document.querySelectorAll('.audit-row').forEach(r => r.classList.remove('on'));
  const row = document.getElementById(`al-${id}`);
  if (row) row.classList.add('on');

  const body = document.getElementById('audit-detail-body');
  if (!body) return;

  const detailsHtml = log.details
    ? `<div style="margin-top:14px">
        <div style="font-size:9px;color:var(--t2);letter-spacing:.16em;text-transform:uppercase;margin-bottom:6px">Details</div>
        <div class="code-block">${esc(typeof log.details === 'string' ? log.details : JSON.stringify(log.details, null, 2))}</div>
      </div>`
    : '';

  const hashHtml = (log.log_hash || log.previous_hash)
    ? `<div style="margin-top:14px">
        <div style="font-size:9px;color:var(--t2);letter-spacing:.16em;text-transform:uppercase;margin-bottom:6px">Hash Chain</div>
        <div class="kv-grid">
          <span class="kv-k">Hash</span>
          <span class="kv-v mono" style="font-size:9px;word-break:break-all;color:var(--ok)">
            ${log.log_hash ? esc(log.log_hash.slice(0, 40)) + '…' : '—'}
          </span>
          <span class="kv-k">Prev Hash</span>
          <span class="kv-v mono" style="font-size:9px;word-break:break-all;color:var(--t2)">
            ${log.previous_hash ? esc(log.previous_hash.slice(0, 40)) + '…' : 'genesis block'}
          </span>
        </div>
      </div>`
    : '';

  body.innerHTML = `
    <div style="margin-bottom:14px">
      <div style="font-size:9px;color:var(--t2);letter-spacing:.1em;text-transform:uppercase;margin-bottom:4px">Action</div>
      <div style="font-size:13px;color:var(--t0);font-weight:500;line-height:1.3">${esc(log.action)}</div>
    </div>
    <div class="kv-grid">
      <span class="kv-k">Sequence #</span>
      <span class="kv-v mono">${log.sequence_number}</span>
      <span class="kv-k">Severity</span>
      <span class="kv-v"><span class="sev ${sevCls(log.severity)}">${log.severity}</span></span>
      <span class="kv-k">Actor</span>
      <span class="kv-v">${esc(log.actor_username || 'system')}</span>
      <span class="kv-k">Timestamp</span>
      <span class="kv-v">${fmt(log.created_at)}</span>
      <span class="kv-k">Resource</span>
      <span class="kv-v">
        ${esc(log.resource_type || '—')}
        ${log.resource_id ? `<span class="mono" style="font-size:9px;color:var(--t2)"> ${esc(log.resource_id.slice(0,12))}…</span>` : ''}
      </span>
    </div>
    <div style="margin-top:14px">
      <div style="font-size:9px;color:var(--t2);letter-spacing:.16em;text-transform:uppercase;margin-bottom:6px">Description</div>
      <div style="color:var(--t1);font-size:11px;line-height:1.7">${esc(log.description)}</div>
    </div>
    ${detailsHtml}
    ${hashHtml}`;
}

async function downloadAudit(what) {
  // An API call first, because it renews an expired session and a link can't
  await api('/audit/logs?limit=1');
  window.location.href = `${API}/audit/${what}`;
}

async function verifyChain() {
  const badge  = document.getElementById('chain-verify-badge');
  const result = document.getElementById('chain-result');
  if (!badge || !result) return;

  badge.textContent  = 'verifying…';
  badge.style.color  = 'var(--t2)';
  result.classList.add('d-none');

  try {
    const d = await api('/audit/verify');
    const nodes = document.querySelectorAll('#chain-vis .chain-node');

    if (d.valid) {
      badge.textContent = `✓ ${d.total_entries} entries verified`;
      badge.style.color = 'var(--ok)';
      result.innerHTML  = `<span style="color:var(--ok)">✓ Chain intact — all ${d.total_entries} HMAC signatures are valid.</span>`
        + (d.checkpoint
          ? `<br>Newest signed checkpoint: ${esc(String(d.checkpoint.size))} entries, ${fmt(d.checkpoint.time)}.`
          : `<br><span style="color:var(--warn)">No signed checkpoint yet, so deleted newest entries would not be noticed.</span>`);
      nodes.forEach(n => { n.classList.remove('bad'); n.classList.add('ok'); });
    } else {
      const n = (d.tampered_entries || []).length;
      badge.textContent = `✗ tampered`;
      badge.style.color = 'var(--err)';
      result.innerHTML  = `<span style="color:var(--err)">✗ Integrity violation — ${n} tampered entr${n === 1 ? 'y' : 'ies'} detected!</span>`;
      nodes.forEach(n => { n.classList.remove('ok'); n.classList.add('bad'); });
    }
    result.classList.remove('d-none');
  } catch (e) {
    badge.textContent = 'error';
    badge.style.color = 'var(--err)';
    result.innerHTML  = `<span style="color:var(--err)">Verification failed: ${esc(e.message)}</span>`;
    result.classList.remove('d-none');
  }
}

// ── Add Peer Modal ───────────────────────────────────────────────
function showAddPeerModal() {
  document.getElementById('peer-name').value        = '';
  document.getElementById('peer-pubkey').value      = '';
  document.getElementById('peer-description').value = '';
  document.getElementById('add-peer-error').classList.add('d-none');
  new bootstrap.Modal(document.getElementById('addPeerModal')).show();
}

async function addPeer() {
  const name   = document.getElementById('peer-name').value.trim();
  const pubkey = document.getElementById('peer-pubkey').value.trim();
  const desc   = document.getElementById('peer-description').value.trim();
  const errEl  = document.getElementById('add-peer-error');
  errEl.classList.add('d-none');

  if (!name || !pubkey) {
    errEl.textContent = 'Name and public key are required.';
    errEl.classList.remove('d-none');
    return;
  }
  if (pubkey.length !== 44) {
    errEl.textContent = `Public key must be 44 characters (got ${pubkey.length}).`;
    errEl.classList.remove('d-none');
    return;
  }

  try {
    await api('/peers/', 'POST', {
      name,
      public_key:  pubkey,
      description: desc || null,
    });
    bootstrap.Modal.getInstance(document.getElementById('addPeerModal')).hide();
    // Reload current page data
    if (currentPage === 'peers')    renderPeers(_peersFilter);
    else if (currentPage === 'overview') renderOverview();
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('d-none');
  }
}

// ── Peer actions ─────────────────────────────────────────────────
async function suspendPeer(id) {
  if (!confirm('Suspend this peer? Their IP assignment will be held for restoration.')) return;
  try {
    await api(`/peers/${id}/suspend`, 'POST');
    closeDrawer();
    currentPage === 'peers' ? renderPeers(_peersFilter) : renderOverview();
  } catch (e) { alert('Failed to suspend: ' + e.message); }
}

async function restorePeer(id) {
  try {
    await api(`/peers/${id}/restore`, 'POST');
    closeDrawer();
    currentPage === 'peers' ? renderPeers(_peersFilter) : renderOverview();
  } catch (e) { alert('Failed to restore: ' + e.message); }
}

// ── Revoke Peer — 2FA Guard (peer statechart §5) ─────────────────
// Revoke is irreversible — requires a live TOTP code before the API call fires.

let _revokingPeerId   = null;
let _revokingPeerName = null;

function revokePeer(id, name) {
  _revokingPeerId   = id;
  _revokingPeerName = name || id;

  const lbl = document.getElementById('revoke-peer-label');
  if (lbl) lbl.textContent = _revokingPeerName;

  const errEl = document.getElementById('revoke-modal-error');
  if (errEl) errEl.textContent = '';

  const inp = document.getElementById('revoke-totp-code');
  if (inp) inp.value = '';

  const btn = document.getElementById('revoke-submit-btn');
  if (btn) { btn.disabled = false; btn.textContent = 'Revoke Now →'; }

  document.getElementById('revokeConfirmModal').classList.remove('d-none');
  setTimeout(() => inp && inp.focus(), 50);
}

function closeRevokeModal() {
  document.getElementById('revokeConfirmModal').classList.add('d-none');
  _revokingPeerId = _revokingPeerName = null;
}

async function submitRevoke() {
  const code = (document.getElementById('revoke-totp-code').value || '').trim();
  const errEl = document.getElementById('revoke-modal-error');

  if (!code || code.length !== 6 || !/^\d{6}$/.test(code)) {
    errEl.textContent = 'Enter your 6-digit authenticator code.';
    return;
  }

  const btn = document.getElementById('revoke-submit-btn');
  btn.disabled    = true;
  btn.textContent = 'Revoking…';
  errEl.textContent = '';

  try {
    await api(`/peers/${_revokingPeerId}/revoke`, 'POST', { totp_code: code });
    closeRevokeModal();
    closeDrawer();
    currentPage === 'peers' ? renderPeers(_peersFilter) : renderOverview();
  } catch (e) {
    errEl.textContent = e.message || 'Revocation failed.';
    btn.disabled    = false;
    btn.textContent = 'Revoke Now →';
  }
}

// ── NFR9: Key Rotation ────────────────────────────────────────────

let _rotatingPeerId = null;

function showRotateKeyModal(peerId) {
  _rotatingPeerId = peerId;
  const peer = _peersData.find(p => p.id === peerId);
  document.getElementById('rotate-peer-label').textContent =
    peer ? peer.name : peerId;
  document.getElementById('rotate-new-key').value = '';
  document.getElementById('rotate-key-error').textContent = '';
  document.getElementById('rotateKeyModal').classList.remove('d-none');
}

function closeRotateKeyModal() {
  _rotatingPeerId = null;
  document.getElementById('rotateKeyModal').classList.add('d-none');
}

async function submitKeyRotation() {
  const newKey = document.getElementById('rotate-new-key').value.trim();
  const errEl  = document.getElementById('rotate-key-error');
  errEl.textContent = '';

  if (!newKey || newKey.length !== 44) {
    errEl.textContent = 'WireGuard public key must be exactly 44 base64 characters.';
    return;
  }

  const btn = document.getElementById('rotate-key-submit-btn');
  btn.disabled = true;
  btn.textContent = 'Rotating…';

  try {
    const result = await api(`/peers/${_rotatingPeerId}/rotate-key`, 'POST',
      { new_public_key: newKey });
    closeRotateKeyModal();
    closeDrawer();
    currentPage === 'peers' ? renderPeers(_peersFilter) : renderOverview();
    // Re-open drawer with fresh data so rotation banner appears
    setTimeout(() => openDrawer(result.peer_id), 200);
  } catch (e) {
    errEl.textContent = e.message || 'Key rotation failed.';
    btn.disabled = false;
    btn.textContent = 'Initiate Rotation';
  }
}

async function confirmRotation(peerId) {
  const peer = _peersData.find(p => p.id === peerId);
  const name = peer ? peer.name : 'this peer';
  if (!confirm(
    `Confirm key rotation for "${name}"?\n\n` +
    `The old key will be immediately evicted from WireGuard. ` +
    `Make sure the client is already connected with the new key.`
  )) return;

  try {
    await api(`/peers/${peerId}/confirm-rotation`, 'POST');
    closeDrawer();
    currentPage === 'peers' ? renderPeers(_peersFilter) : renderOverview();
  } catch (e) { alert('Rotation confirmation failed: ' + e.message); }
}

// ── Users page (super_admin only) ────────────────────────────────
let _usersData   = [];
let _usersFilter = 'all';

async function renderUsers(filter) {
  _usersFilter = filter || _usersFilter || 'all';

  let users = [];
  try {
    users = await api('/auth/users');
    _usersData = users || [];
    document.getElementById('sb-ct-users').textContent = _usersData.length;
  } catch (e) {
    document.getElementById('page-content').innerHTML =
      `<div class="empty-cell" style="color:var(--err)">Failed to load users: ${esc(e.message)}</div>`;
    return;
  }

  const roleFilters = ['all', 'super_admin', 'admin', 'viewer'];
  let visible = _usersFilter === 'all'
    ? users
    : users.filter(u => u.role === _usersFilter);

  document.getElementById('page-content').innerHTML = `
    <div class="anim">
      <div class="pg-head">
        <div>
          <div class="pg-title">Users</div>
          <div class="pg-sub">Manage administrator accounts and access roles</div>
        </div>
        <button class="btn prim" onclick="showAddUserModal()">+ Create User</button>
      </div>

      <div class="panel">
        <div class="filter-bar">
          ${roleFilters.map(f => `
            <button class="filter-btn ${_usersFilter === f ? 'on' : ''}"
                    onclick="renderUsers('${f}')">
              ${f === 'all' ? 'All' : f.replace(/_/g, ' ')}
            </button>`).join('')}
          <div style="flex:1"></div>
          <span style="font-size:10px;color:var(--t2)">
            ${visible.length} user${visible.length !== 1 ? 's' : ''}
          </span>
        </div>

        <div class="tbl-wrap">
          <table>
            <thead>
              <tr>
                <th>Username</th>
                <th>Email</th>
                <th>Role</th>
                <th>MFA</th>
                <th>Status</th>
                <th>Last Login</th>
                <th>Created</th>
              </tr>
            </thead>
            <tbody>
              ${visible.length === 0
                ? `<tr><td colspan="7" class="empty-cell">No users${_usersFilter !== 'all' ? ` with role "${_usersFilter}"` : ''}.</td></tr>`
                : visible.map(u => `
                  <tr>
                    <td style="color:var(--t0);font-weight:500">${esc(u.username)}</td>
                    <td style="color:var(--t1)">${esc(u.email)}</td>
                    <td>${roleChip(u.role)}</td>
                    <td>
                      <span style="font-size:9px;letter-spacing:.08em;
                                   color:${u.mfa_enabled ? 'var(--ok)' : 'var(--t2)'}">
                        ${u.mfa_enabled ? '✓ enabled' : '— off'}
                      </span>
                    </td>
                    <td>
                      <span style="font-size:9px;letter-spacing:.08em;
                                   color:${u.is_active ? 'var(--ok)' : 'var(--err)'}">
                        ${u.is_active ? '● active' : '○ inactive'}
                      </span>
                    </td>
                    <td style="color:var(--t2)">${u.last_login ? fmtShort(u.last_login) : '—'}</td>
                    <td style="color:var(--t2)">${fmtShort(u.created_at)}</td>
                  </tr>`).join('')}
            </tbody>
          </table>
        </div>

        ${visible.length > 0 ? `
        <div class="tbl-foot">
          <span>${visible.length} result${visible.length !== 1 ? 's' : ''}</span>
          <span style="color:var(--t2)">only super_admin can create users</span>
        </div>` : ''}
      </div>
    </div>`;
}

function roleChip(role) {
  const cls  = role === 'super_admin' ? 'sa' : role === 'admin' ? 'ad' : 'vi';
  const lbl  = role === 'super_admin' ? 'super_admin' : role;
  return `<span class="role ${cls}">${esc(lbl)}</span>`;
}

function showAddUserModal() {
  ['user-username', 'user-email', 'user-password'].forEach(id =>
    document.getElementById(id).value = '');
  document.getElementById('user-role').value = 'viewer';
  document.getElementById('add-user-error').classList.add('d-none');
  new bootstrap.Modal(document.getElementById('addUserModal')).show();
}

async function addUser() {
  const username = document.getElementById('user-username').value.trim();
  const email    = document.getElementById('user-email').value.trim();
  const password = document.getElementById('user-password').value;
  const role     = document.getElementById('user-role').value;
  const errEl    = document.getElementById('add-user-error');
  errEl.classList.add('d-none');

  if (!username || !email || !password) {
    errEl.textContent = 'Username, email and password are all required.';
    errEl.classList.remove('d-none');
    return;
  }
  if (password.length < 12) {
    errEl.textContent = 'Password must be at least 12 characters.';
    errEl.classList.remove('d-none');
    return;
  }

  const btn = document.querySelector('#addUserModal .btn.prim');
  if (btn) { btn.disabled = true; btn.textContent = 'Creating…'; }

  try {
    await api('/auth/register', 'POST', { username, email, password, role });
    bootstrap.Modal.getInstance(document.getElementById('addUserModal')).hide();
    renderUsers(_usersFilter);
  } catch (e) {
    errEl.textContent = e.message;
    errEl.classList.remove('d-none');
  } finally {
    if (btn) { btn.disabled = false; btn.textContent = 'Create User →'; }
  }
}


// ── Settings page ─────────────────────────────────────────────────
async function renderSettings() {
  document.getElementById('page-content').innerHTML = `
    <div class="anim">
      <div class="pg-head">
        <div>
          <div class="pg-title">Settings</div>
          <div class="pg-sub">Account security — signed in as <span style="color:var(--t1)">${esc(currentUser?.username || '—')}</span></div>
        </div>
      </div>

      <!-- MFA Card -->
      <div class="panel" style="max-width:680px">
        <div class="panel-h">
          <span class="panel-title">Multi-Factor Authentication</span>
          <span id="mfa-status-badge" style="font-size:10px;color:var(--ok)">enabled</span>
        </div>
        <div class="panel-body">

          <div id="mfa-already-on">
            <div style="display:flex;align-items:center;gap:10px;margin-bottom:12px">
              <span style="color:var(--ok);font-size:20px">✓</span>
              <span style="color:var(--ok);font-size:12px;font-weight:500">MFA is active on this account</span>
            </div>
            <div style="color:var(--t1);font-size:11px;line-height:1.8">
              Your account is protected with TOTP two-factor authentication.
              You'll be prompted for a 6-digit code from your authenticator app on every login.
            </div>
            <div style="margin-top:14px;padding:10px 12px;background:var(--bg2);border:1px solid var(--b);font-size:10px;color:var(--t2)">
              Lost your authenticator? The README explains how an operator resets MFA for an account.
            </div>
          </div>
        </div>
      </div>

      <!-- Session info card -->
      <div class="panel" style="max-width:680px">
        <div class="panel-h">
          <span class="panel-title">Session</span>
        </div>
        <div class="panel-body">
          <div class="kv-grid">
            <span class="kv-k">Username</span>
            <span class="kv-v">${esc(currentUser?.username || '—')}</span>
            <span class="kv-k">Role</span>
            <span class="kv-v">${roleChip(currentUser?.role || 'viewer')}</span>
            <span class="kv-k">Token type</span>
            <span class="kv-v mono" style="color:var(--t1)">JWT Bearer (in-memory only)</span>
            <span class="kv-k">Storage</span>
            <span class="kv-v" style="color:var(--ok)">JS memory — never persisted to disk</span>
          </div>
          <div style="margin-top:14px;display:flex;gap:8px">
            <button class="btn dng" onclick="logout()">Sign Out</button>
          </div>
        </div>
      </div>
    </div>`;
}


// ── Global search ────────────────────────────────────────────────
function onGlobalSearch(q) {
  const sq = q.trim();
  _peersSearch = sq;

  if (currentPage === 'peers') {
    renderPeers(_peersFilter);
  } else if (sq.length > 0) {
    // Switch to peers without resetting _peersSearch (navigate() would clear it)
    currentPage = 'peers';
    document.querySelectorAll('.sb-item').forEach(el =>
      el.classList.toggle('on', el.dataset.page === 'peers'));
    document.getElementById('tb-cur-page').textContent = 'peers';
    closeDrawer();
    document.getElementById('page-content').innerHTML =
      `<div class="empty-cell">Loading…</div>`;
    renderPeers('all');
  }
}

// ── Helpers ──────────────────────────────────────────────────────
function esc(s) {
  if (s == null) return '';
  return String(s)
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#x27;');
}

function chipHtml(status) {
  const labels = {
    active: 'active',
    suspended: 'suspended',
    revoked: 'revoked',
    archived: 'archived',
    rejected: 'rejected',
    key_rotation_pending: '⟳ rotating',
    pending_validation: 'provisioning',
    ip_assigned: 'provisioning',
  };
  const label = labels[status] || String(status).replace(/_/g, ' ');
  return `<span class="chip ${esc(status)}"><span class="dot"></span>${esc(label)}</span>`;
}

function sevCls(s) {
  if (s === 'critical' || s === 'alert') return 'critical';
  if (s === 'warning'  || s === 'warn')  return 'warn';
  return 'info';
}

function fmtKey(k) {
  if (!k) return '—';
  return k.length > 22 ? k.slice(0, 10) + '…' + k.slice(-6) : k;
}

function fmt(dt) {
  if (!dt) return '—';
  try { return new Date(dt).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }); }
  catch { return String(dt); }
}

function fmtShort(dt) {
  if (!dt) return '—';
  try {
    const d = new Date(dt);
    return d.toLocaleDateString(undefined, { month: 'short', day: 'numeric' })
         + ' ' + d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' });
  } catch { return String(dt); }
}

function fmtBytes(b) {
  if (!b || b === 0) return '—';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0;
  while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
  return b.toFixed(1) + '\u202f' + u[i];
}

function fmtAgo(ts) {
  if (!ts || ts === 0) return '—';
  const s = Math.floor(Date.now() / 1000) - ts;
  if (s < 60)    return `${s}s ago`;
  if (s < 3600)  return `${Math.floor(s / 60)}m ago`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
  return new Date(ts * 1000).toLocaleDateString();
}

// ── Keyboard shortcuts ───────────────────────────────────────────
document.addEventListener('keydown', e => {
  const tag = document.activeElement?.tagName;
  if (tag === 'INPUT' || tag === 'TEXTAREA') {
    if (e.key === 'Enter') {
      const s1 = document.getElementById('login-step1');
      const s2 = document.getElementById('login-step2');
      const s3 = document.getElementById('login-setup');
      if (document.getElementById('login-screen').classList.contains('d-none')) return;
      if (s1 && !s1.classList.contains('d-none')) handleLogin();
      else if (s2 && !s2.classList.contains('d-none')) handleMFA();
      else if (s3 && !s3.classList.contains('d-none')) handleSetup();
    }
    return;
  }
  if (e.key === 'Escape') closeDrawer();
});
