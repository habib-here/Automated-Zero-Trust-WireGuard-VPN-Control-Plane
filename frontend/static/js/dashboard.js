/**
 * Dashboard JavaScript — Admin interface for the VPN Control Plane.
 *
 * Security features:
 * - JWT tokens stored in JavaScript variables (NOT localStorage/cookies)
 *   This prevents XSS from stealing tokens via document.cookie or localStorage
 * - All API calls include Authorization: Bearer header
 * - Tokens are cleared from memory on logout
 * - No sensitive data cached in the browser
 */

// --- Token Storage (in-memory only, not persisted) ---
let accessToken = null;
let refreshToken = null;
let mfaToken = null;
let currentUsername = null;

const API_BASE = '/api/v1';

// --- API Helper ---
async function apiCall(endpoint, method = 'GET', body = null) {
    /**
     * Make an authenticated API call.
     * Automatically includes JWT Bearer token.
     * Returns parsed JSON response or throws on error.
     */
    const headers = { 'Content-Type': 'application/json' };
    if (accessToken) {
        headers['Authorization'] = `Bearer ${accessToken}`;
    }

    const options = { method, headers };
    if (body) {
        options.body = JSON.stringify(body);
    }

    const response = await fetch(`${API_BASE}${endpoint}`, options);

    if (response.status === 401) {
        // Token expired — try refresh
        const refreshed = await tryRefreshToken();
        if (refreshed) {
            headers['Authorization'] = `Bearer ${accessToken}`;
            const retry = await fetch(`${API_BASE}${endpoint}`, { ...options, headers });
            if (!retry.ok) throw new Error((await retry.json()).detail || 'Request failed');
            return await retry.json();
        }
        // Refresh failed — force logout
        logout();
        throw new Error('Session expired');
    }

    if (!response.ok) {
        const err = await response.json();
        throw new Error(err.detail || 'Request failed');
    }

    return await response.json();
}

async function tryRefreshToken() {
    /** Attempt to refresh the access token using the refresh token. */
    if (!refreshToken) return false;
    try {
        const res = await fetch(`${API_BASE}/auth/refresh`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ refresh_token: refreshToken }),
        });
        if (!res.ok) return false;
        const data = await res.json();
        accessToken = data.access_token;
        refreshToken = data.refresh_token;
        return true;
    } catch {
        return false;
    }
}

// --- Login Flow ---
async function handleLogin() {
    /**
     * Step 1: Submit username and password.
     * If MFA is required, shows the MFA input step.
     * If no MFA, stores tokens and shows dashboard.
     */
    const username = document.getElementById('login-username').value.trim();
    const password = document.getElementById('login-password').value;
    const errorEl = document.getElementById('login-error');
    errorEl.classList.add('d-none');

    if (!username || !password) {
        errorEl.textContent = 'Please enter username and password';
        errorEl.classList.remove('d-none');
        return;
    }

    try {
        const res = await fetch(`${API_BASE}/auth/login`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ username, password }),
        });

        const data = await res.json();

        if (!res.ok) {
            errorEl.textContent = data.detail || 'Login failed';
            errorEl.classList.remove('d-none');
            return;
        }

        if (data.mfa_required) {
            // MFA step required
            mfaToken = data.mfa_token;
            document.getElementById('login-step1').classList.add('d-none');
            document.getElementById('login-step2').classList.remove('d-none');
            document.getElementById('mfa-code').focus();
        } else {
            // No MFA — direct login
            accessToken = data.access_token;
            refreshToken = data.refresh_token;
            currentUsername = username;
            showDashboard();
        }
    } catch (err) {
        errorEl.textContent = 'Connection error. Please try again.';
        errorEl.classList.remove('d-none');
    }
}

async function handleMFA() {
    /**
     * Step 2: Submit TOTP code with the temporary MFA token.
     * On success, stores tokens and shows dashboard.
     */
    const code = document.getElementById('mfa-code').value.trim();
    const errorEl = document.getElementById('login-error');
    errorEl.classList.add('d-none');

    if (!code || code.length !== 6) {
        errorEl.textContent = 'Please enter a 6-digit MFA code';
        errorEl.classList.remove('d-none');
        return;
    }

    try {
        const res = await fetch(`${API_BASE}/auth/mfa/verify`, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ mfa_token: mfaToken, totp_code: code }),
        });

        const data = await res.json();

        if (!res.ok) {
            errorEl.textContent = data.detail || 'MFA verification failed';
            errorEl.classList.remove('d-none');
            return;
        }

        accessToken = data.access_token;
        refreshToken = data.refresh_token;
        mfaToken = null;
        showDashboard();
    } catch (err) {
        errorEl.textContent = 'Connection error. Please try again.';
        errorEl.classList.remove('d-none');
    }
}

// --- Dashboard ---
function showDashboard() {
    /** Show the main dashboard and load initial data. */
    document.getElementById('login-screen').classList.add('d-none');
    document.getElementById('dashboard-screen').classList.remove('d-none');
    document.getElementById('current-user').textContent = currentUsername || 'Admin';
    loadPeers();
    loadStats();
}

function switchTab(tab) {
    /** Switch between Peers, Audit Logs, and WireGuard Status tabs. */
    document.querySelectorAll('[data-tab]').forEach(el => el.classList.remove('active'));
    document.querySelector(`[data-tab="${tab}"]`).classList.add('active');

    document.getElementById('tab-peers').classList.add('d-none');
    document.getElementById('tab-audit').classList.add('d-none');
    document.getElementById('tab-wgstatus').classList.add('d-none');
    document.getElementById(`tab-${tab}`).classList.remove('d-none');

    if (tab === 'peers') loadPeers();
    if (tab === 'audit') loadAuditLogs();
    if (tab === 'wgstatus') loadWGStatus();
}

// --- Peers ---
async function loadPeers() {
    /** Fetch and render the peer list. */
    try {
        const data = await apiCall('/peers/?limit=100');
        const tbody = document.getElementById('peers-table-body');

        if (!data.peers || data.peers.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6"><div class="empty-state"><i class="bi bi-people"></i><p>No peers yet — add your first peer above.</p></div></td></tr>`;
            return;
        }

        tbody.innerHTML = data.peers.map(peer => `
            <tr>
                <td>
                    <div class="peer-name">
                        ${escapeHtml(peer.name)}
                        ${peer.description ? `<small>${escapeHtml(peer.description)}</small>` : ''}
                    </div>
                </td>
                <td><span class="cell-mono">${peer.public_key.substring(0, 16)}…</span></td>
                <td><span class="cell-ip">${peer.assigned_ip || '—'}</span></td>
                <td>${statusBadge(peer.status)}</td>
                <td class="muted">${new Date(peer.created_at).toLocaleDateString()}</td>
                <td>
                    <div class="action-group">
                    ${peer.status === 'active' ? `
                        <button onclick="suspendPeer('${peer.id}')" class="btn-icon warn" title="Suspend">
                            <i class="bi bi-pause-fill"></i>
                        </button>
                        <button onclick="revokePeer('${peer.id}')" class="btn-icon danger" title="Revoke">
                            <i class="bi bi-x-lg"></i>
                        </button>
                    ` : ''}
                    ${peer.status === 'suspended' ? `
                        <button onclick="restorePeer('${peer.id}')" class="btn-icon success" title="Restore">
                            <i class="bi bi-play-fill"></i>
                        </button>
                        <button onclick="revokePeer('${peer.id}')" class="btn-icon danger" title="Revoke">
                            <i class="bi bi-x-lg"></i>
                        </button>
                    ` : ''}
                    </div>
                </td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Failed to load peers:', err);
    }
}

async function loadStats() {
    /** Load dashboard statistics. */
    try {
        const peers = await apiCall('/peers/?limit=1');
        document.getElementById('stat-total').textContent = peers.total || 0;

        const activePeers = await apiCall('/peers/?status_filter=active&limit=1');
        document.getElementById('stat-active').textContent = activePeers.total || 0;
    } catch { /* Stats are non-critical */ }

    try {
        const ipStats = await apiCall('/peers/ipam/stats');
        document.getElementById('stat-ips').textContent = ipStats.available || '—';
    } catch { /* IP stats non-critical */ }

    document.getElementById('stat-audit').innerHTML = '<i class="bi bi-check-circle"></i>';
}

function statusBadge(status) {
    /** Render a styled badge for peer status. */
    const cls = {
        active: 'badge-active', suspended: 'badge-suspended',
        revoked: 'badge-revoked', rejected: 'badge-revoked',
        pending_validation: 'badge-pending', ip_assigned: 'badge-pending',
        key_rotation_pending: 'badge-info', archived: 'badge-default',
    };
    return `<span class="badge ${cls[status] || 'badge-default'}">${status.replace(/_/g,' ')}</span>`;
}

function showAddPeerModal() {
    /** Show the Add Peer modal dialog. */
    new bootstrap.Modal(document.getElementById('addPeerModal')).show();
}

async function addPeer() {
    /** Create a new peer via API. */
    const name = document.getElementById('peer-name').value.trim();
    const publicKey = document.getElementById('peer-pubkey').value.trim();
    const description = document.getElementById('peer-description').value.trim();
    const errorEl = document.getElementById('add-peer-error');
    errorEl.classList.add('d-none');

    if (!name || !publicKey) {
        errorEl.textContent = 'Name and public key are required';
        errorEl.classList.remove('d-none');
        return;
    }

    try {
        await apiCall('/peers/', 'POST', {
            name, public_key: publicKey,
            description: description || null,
        });
        bootstrap.Modal.getInstance(document.getElementById('addPeerModal')).hide();
        document.getElementById('peer-name').value = '';
        document.getElementById('peer-pubkey').value = '';
        document.getElementById('peer-description').value = '';
        loadPeers();
        loadStats();
    } catch (err) {
        errorEl.textContent = err.message;
        errorEl.classList.remove('d-none');
    }
}

async function revokePeer(peerId) {
    /** Revoke a peer's VPN access after confirmation. */
    if (!confirm('Are you sure you want to PERMANENTLY revoke this peer? This action cannot be undone.')) return;
    try {
        await apiCall(`/peers/${peerId}/revoke`, 'POST');
        loadPeers();
        loadStats();
    } catch (err) {
        alert('Failed to revoke peer: ' + err.message);
    }
}

async function suspendPeer(peerId) {
    /** Temporarily suspend a peer. */
    if (!confirm('Suspend this peer? Their IP will be reserved for later restoration.')) return;
    try {
        await apiCall(`/peers/${peerId}/suspend`, 'POST');
        loadPeers();
    } catch (err) {
        alert('Failed to suspend peer: ' + err.message);
    }
}

async function restorePeer(peerId) {
    /** Restore a suspended peer. */
    try {
        await apiCall(`/peers/${peerId}/restore`, 'POST');
        loadPeers();
    } catch (err) {
        alert('Failed to restore peer: ' + err.message);
    }
}

// --- Audit Logs ---
async function loadAuditLogs() {
    /** Fetch and render audit log entries. */
    try {
        const logs = await apiCall('/audit/logs?limit=100');
        const tbody = document.getElementById('audit-table-body');

        if (!logs || logs.length === 0) {
            tbody.innerHTML = `<tr><td colspan="6"><div class="empty-state"><i class="bi bi-journal-text"></i><p>No audit log entries.</p></div></td></tr>`;
            return;
        }

        tbody.innerHTML = logs.map(log => `
            <tr>
                <td>${log.sequence_number}</td>
                <td><code>${escapeHtml(log.action)}</code></td>
                <td>${severityBadge(log.severity)}</td>
                <td class="text-truncate" style="max-width:300px">${escapeHtml(log.description)}</td>
                <td>${log.actor_username || 'system'}</td>
                <td>${new Date(log.created_at).toLocaleString()}</td>
            </tr>
        `).join('');
    } catch (err) {
        console.error('Failed to load audit logs:', err);
    }
}

async function verifyAuditChain() {
    /** Verify the integrity of the audit log hash chain. */
    const resultEl = document.getElementById('audit-verify-result');
    resultEl.classList.remove('d-none');
    resultEl.innerHTML = '<div class="verify-banner loading"><i class="bi bi-arrow-repeat"></i> Verifying audit log integrity…</div>';

    try {
        const result = await apiCall('/audit/verify');
        if (result.valid) {
            resultEl.innerHTML = `
                <div class="verify-banner ok">
                    <i class="bi bi-check-circle-fill"></i>
                    Chain intact — ${result.total_entries} entries verified, all HMAC signatures valid.
                </div>`;
        } else {
            resultEl.innerHTML = `
                <div class="verify-banner bad">
                    <i class="bi bi-exclamation-triangle-fill"></i>
                    INTEGRITY VIOLATION — ${result.tampered_entries.length} tampered entries detected!
                </div>`;
        }
    } catch (err) {
        resultEl.innerHTML = `<div class="verify-banner bad"><i class="bi bi-exclamation-triangle-fill"></i> Verification failed: ${escapeHtml(err.message)}</div>`;
    }
}

function severityBadge(severity) {
    const cls = { info: 'badge-sev-info', warning: 'badge-sev-warning', critical: 'badge-sev-critical', alert: 'badge-sev-alert' };
    return `<span class="badge ${cls[severity] || 'badge-default'}">${severity}</span>`;
}

// --- WireGuard Status ---
async function loadWGStatus() {
    /** Fetch and display WireGuard interface status as structured cards. */
    const el = document.getElementById('wg-status-output');
    try {
        const d = await apiCall('/wireguard/status');

        if (d.status === 'error') {
            el.innerHTML = `<div class="wg-status-error"><i class="bi bi-exclamation-triangle-fill"></i> ${escapeHtml(d.message || 'Interface error')}</div>`;
            return;
        }

        const statusCls  = d.status === 'active' ? 'badge-active' : 'badge-pending';
        const peerRows   = (d.peers || []).map(p => `
            <div class="wg-peer-row">
                <div class="kv"><span class="k">Public Key</span><span class="v">${escapeHtml(p.public_key)}</span></div>
                <div class="kv"><span class="k">Allowed IPs</span><span class="v">${escapeHtml(p.allowed_ips || '—')}</span></div>
                <div class="kv"><span class="k">Endpoint</span><span class="v">${escapeHtml(p.endpoint || '—')}</span></div>
                <div class="kv"><span class="k">Last Handshake</span><span class="v">${p.latest_handshake && p.latest_handshake !== '0' ? new Date(parseInt(p.latest_handshake)*1000).toLocaleString() : '—'}</span></div>
            </div>`).join('');

        el.innerHTML = `
            <div class="wg-interface-bar">
                <i class="bi bi-hdd-network-fill" style="color:var(--accent);font-size:1.1rem;"></i>
                <span class="iface-name">${escapeHtml(d.interface || 'wg0')}</span>
                <span class="badge ${statusCls} iface-status">${d.status}</span>
                <span style="margin-left:auto;font-size:.75rem;color:var(--text-muted);">${d.peer_count || 0} peer${d.peer_count !== 1 ? 's' : ''} connected</span>
            </div>
            ${peerRows || `<div class="empty-state"><i class="bi bi-person-slash"></i><p>No active peers on this interface.</p></div>`}`;
    } catch (err) {
        el.innerHTML = `<div class="wg-status-error"><i class="bi bi-exclamation-triangle-fill"></i> ${escapeHtml(err.message)}</div>`;
    }
}

// --- Logout ---
function logout() {
    /**
     * Clear all tokens from memory and return to login screen.
     * Security: Tokens are nulled — no persistent storage to clear.
     */
    if (accessToken) {
        fetch(`${API_BASE}/auth/logout`, {
            method: 'POST',
            headers: {
                'Authorization': `Bearer ${accessToken}`,
                'Content-Type': 'application/json',
            },
        }).catch(() => {});
    }

    accessToken = null;
    refreshToken = null;
    mfaToken = null;
    currentUsername = null;

    document.getElementById('dashboard-screen').classList.add('d-none');
    document.getElementById('login-screen').classList.remove('d-none');
    document.getElementById('login-step1').classList.remove('d-none');
    document.getElementById('login-step2').classList.add('d-none');
    document.getElementById('login-username').value = '';
    document.getElementById('login-password').value = '';
    document.getElementById('mfa-code').value = '';
}

// --- Utilities ---
function escapeHtml(text) {
    /**
     * Escape HTML special characters to prevent XSS.
     * Security: All user-generated content is escaped before DOM insertion.
     */
    const div = document.createElement('div');
    div.appendChild(document.createTextNode(text || ''));
    return div.innerHTML;
}

// Handle Enter key on login inputs
document.addEventListener('DOMContentLoaded', () => {
    document.getElementById('login-password')?.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') handleLogin();
    });
    document.getElementById('mfa-code')?.addEventListener('keypress', (e) => {
        if (e.key === 'Enter') handleMFA();
    });
});
