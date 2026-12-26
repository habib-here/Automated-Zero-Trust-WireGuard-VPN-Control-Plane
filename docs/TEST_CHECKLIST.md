# Zero-Trust WireGuard VPN Control Plane
## Test Checklist — FR · NFR · Design Compliance
> Open source project by Habib Ahmed, Muhammad Akash Waris and Abdullah Noman (VulnFox)

---

## 0. Pre-flight (run first — nothing else works without these)

| # | Check | How to verify | Pass? |
|---|-------|--------------|-------|
| P1 | `docker compose up -d --build` exits with code 0 | `echo $?` → `0` | ☐ |
| P2 | All 4 containers are running | `docker compose ps` → api, postgres, redis, (wireguard host) all Up | ☐ |
| P3 | API is reachable | `curl -s http://localhost:8000/health` → `{"status":"ok"}` | ☐ |
| P4 | API logs show WireGuard init | `docker compose logs api | grep -i wireguard` → "interface wg0 is up" | ☐ |
| P5 | Database migrations ran | `docker compose logs api | grep -i "alembic\|migration"` → no errors | ☐ |
| P6 | Redis is reachable from API | `docker compose logs api | grep -i redis` → connected, no errors | ☐ |
| P7 | `/etc/wireguard/wg0.conf` exists on host | `ls -la /etc/wireguard/wg0.conf` → file present, perms 600 | ☐ |
| P8 | `wg0` interface is up inside container | `docker compose exec api ip link show wg0` → state UP | ☐ |

---

## 1. Authentication — Functional Requirements

### 1.1 Login
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-A01 | First login with valid credentials (MFA not set up) | 200 OK + `mfa_setup_required: true` + `setup_token` (no access token yet) | ☐ |
| FR-A02 | Login with wrong password | 401 Unauthorized + `detail` message | ☐ |
| FR-A03 | Login with non-existent username | 401 Unauthorized | ☐ |
| FR-A04 | Login with empty username | 422 Unprocessable Entity | ☐ |
| FR-A05 | Login with empty password | 422 Unprocessable Entity | ☐ |
| FR-A06 | 5th failed login attempt within 1 min | 429 Too Many Requests (rate limit hit) | ☐ |
| FR-A07 | Login with MFA-enabled account | 200 OK + `mfa_required: true` + `mfa_token` (no access token yet) | ☐ |

**How to test via curl:**
```bash
# Password step: returns setup_token (first login) or mfa_token
curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"your_password"}'

# Wrong password
curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"wrong"}'
```

### 1.2 MFA / TOTP
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-B01 | Submit valid 6-digit TOTP code with correct `mfa_token` | 200 OK + `access_token` + `refresh_token` | ☐ |
| FR-B02 | Submit invalid TOTP code | 401 Unauthorized | ☐ |
| FR-B03 | Submit correct code with wrong/expired `mfa_token` | 401 Unauthorized | ☐ |
| FR-B04 | Submit 5-digit code (too short) | 400 / 422 error | ☐ |
| FR-B05 | Reuse an already-used TOTP code | 401 (TOTP codes are single-use per 30s window) | ☐ |
| FR-B06 | First login: send `setup_token` to `/auth/mfa/setup`, then a correct code to `/auth/mfa/setup/confirm` | 200 OK + `access_token` + `refresh_token`, MFA is on | ☐ |
| FR-B07 | First login with a wrong code | 401 Unauthorized, MFA stays off, a new login shows a new QR code | ☐ |
| FR-B08 | Call any protected endpoint with `setup_token` or `mfa_token` | 401 Unauthorized | ☐ |

### 1.3 JWT Tokens
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-C01 | Access a protected endpoint with valid `access_token` | 200 OK | ☐ |
| FR-C02 | Access a protected endpoint with no token | 401 Unauthorized | ☐ |
| FR-C03 | Access a protected endpoint with expired token | 401 Unauthorized | ☐ |
| FR-C04 | Access a protected endpoint with tampered token | 401 Unauthorized | ☐ |
| FR-C05 | Call `/auth/refresh` with valid refresh token | 200 OK + new `access_token` + new `refresh_token` | ☐ |
| FR-C06 | Call `/auth/refresh` with invalid refresh token | 401 Unauthorized | ☐ |

### 1.4 Logout
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-D01 | Logout with valid token | 200 OK, token blacklisted in Redis | ☐ |
| FR-D02 | Use the access token after logout | 401 Unauthorized (blacklisted) | ☐ |
| FR-D03 | Use the refresh token after logout | 401 Unauthorized (blacklisted) | ☐ |

```bash
# Get token (password step, then the 6-digit code)
MFA_TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"your_password"}' | python3 -c "import sys,json; print(json.load(sys.stdin)['mfa_token'])")
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/mfa/verify \
  -H "Content-Type: application/json" \
  -d "{\"mfa_token\":\"$MFA_TOKEN\",\"totp_code\":\"123456\"}" | python3 -c "import sys,json; print(json.load(sys.stdin)['access_token'])")

# Logout
curl -s -X POST http://localhost:8000/api/v1/auth/logout \
  -H "Authorization: Bearer $TOKEN"

# Should fail after logout
curl -s http://localhost:8000/api/v1/peers/ \
  -H "Authorization: Bearer $TOKEN"
```

---

## 2. Peer Management — Functional Requirements

### 2.1 Create Peer
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-E01 | Create peer with valid name + 44-char base64 public key | 201 Created + peer object with `assigned_ip` | ☐ |
| FR-E02 | Create peer with duplicate public key | 400 Bad Request (key already registered) | ☐ |
| FR-E03 | Create peer with duplicate name | 400 Bad Request | ☐ |
| FR-E04 | Create peer with malformed public key (not base64) | 400 / 422 Bad Request | ☐ |
| FR-E05 | Create peer without public key field | 422 Unprocessable Entity | ☐ |
| FR-E06 | New peer gets auto-assigned IP from pool (e.g. 10.10.0.2) | IP in response matches `WG_SUBNET` range | ☐ |
| FR-E07 | Peer is added to `wg0` immediately after creation | `docker compose exec api wg show wg0` shows the peer's public key | ☐ |
| FR-E08 | Peer creation is logged in audit log | `GET /api/v1/audit/logs` → top entry has `action=peer_created` | ☐ |

```bash
# Generate a test WireGuard key pair
wg genkey | tee /tmp/test_priv.key | wg pubkey > /tmp/test_pub.key
PUB=$(cat /tmp/test_pub.key)

# Create peer
curl -s -X POST http://localhost:8000/api/v1/peers/ \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"test-peer-01\",\"public_key\":\"$PUB\",\"description\":\"checklist test\"}"
```

### 2.2 Peer Lifecycle State Machine
```
pending_validation → ip_assigned → active → suspended → active (restored)
                                           → revoked (terminal)
                                           → archived (terminal)
                   → rejected (terminal)
          active → key_rotation_pending → active
```

| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-F01 | Suspend an `active` peer | Status → `suspended`, wg peer removed from interface | ☐ |
| FR-F02 | Suspend an already `suspended` peer | 400 Bad Request (invalid transition) | ☐ |
| FR-F03 | Restore a `suspended` peer | Status → `active`, peer re-added to wg interface | ☐ |
| FR-F04 | Revoke an `active` peer | Status → `revoked`, peer removed from wg interface | ☐ |
| FR-F05 | Revoke a `suspended` peer | Status → `revoked` | ☐ |
| FR-F06 | Attempt action on `revoked` peer | 400 Bad Request | ☐ |
| FR-F07 | Every state change creates an audit log entry | `GET /api/v1/audit/logs` — action logged with correct actor | ☐ |

```bash
PEER_ID="<peer-id-from-create>"

# Suspend
curl -s -X POST http://localhost:8000/api/v1/peers/$PEER_ID/suspend \
  -H "Authorization: Bearer $TOKEN"

# Verify removed from wg
docker compose exec api wg show wg0 | grep $(cat /tmp/test_pub.key | cut -c1-10)

# Restore
curl -s -X POST http://localhost:8000/api/v1/peers/$PEER_ID/restore \
  -H "Authorization: Bearer $TOKEN"

# Revoke
curl -s -X POST http://localhost:8000/api/v1/peers/$PEER_ID/revoke \
  -H "Authorization: Bearer $TOKEN"
```

### 2.3 List & Filter Peers
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-G01 | `GET /peers/` with no filter | All peers returned with pagination | ☐ |
| FR-G02 | `GET /peers/?status_filter=active` | Only active peers | ☐ |
| FR-G03 | `GET /peers/?status_filter=suspended` | Only suspended peers | ☐ |
| FR-G04 | `GET /peers/?limit=2&offset=0` | Max 2 results, `total` reflects real count | ☐ |
| FR-G05 | `GET /peers/?status_filter=invalid_status` | 400 Bad Request | ☐ |
| FR-G06 | `GET /peers/{peer_id}` for existing peer | 200 OK + full peer object | ☐ |
| FR-G07 | `GET /peers/{peer_id}` for non-existent ID | 404 Not Found | ☐ |

### 2.4 IPAM (IP Pool)
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-H01 | `GET /peers/ipam/stats` | Returns `available`, `used`, `total`, `subnet` | ☐ |
| FR-H02 | Revoked peer releases IP back to pool | `available` count increases by 1 after revoke | ☐ |
| FR-H03 | Suspended peer does NOT release IP | IP still allocated during suspension | ☐ |
| FR-H04 | Create peers until pool exhausts | API returns 503 or 400 when no IPs left | ☐ |

---

## 3. WireGuard Interface — Functional Requirements

| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-I01 | `GET /api/v1/wireguard/status` | Returns `status`, `interface`, `listen_port`, `peers[]` | ☐ |
| FR-I02 | `status` field is `"active"` when interface is up | `status == "active"` | ☐ |
| FR-I03 | Active peer appears in `/wireguard/status` peers list | Peer's public key visible in response | ☐ |
| FR-I04 | Suspended peer does NOT appear in `/wireguard/status` | Peer removed from wg interface | ☐ |
| FR-I05 | Revoked peer does NOT appear in `/wireguard/status` | Same as above | ☐ |
| FR-I06 | `wg show wg0` inside container matches API response | Peer count + keys match | ☐ |

```bash
# Check via API
curl -s http://localhost:8000/api/v1/wireguard/status \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# Verify matches kernel state
docker compose exec api sudo wg show wg0
```

---

## 4. Audit Logging — Functional Requirements

| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-J01 | `GET /api/v1/audit/logs` returns entries | Array of log objects with `sequence_number`, `action`, `severity`, `log_hash`, `previous_hash` | ☐ |
| FR-J02 | Log entries are in reverse chronological order (newest first) | `logs[0].sequence_number` > `logs[1].sequence_number` | ☐ |
| FR-J03 | Each entry has `log_hash` field | Not null, 64-char hex string (SHA-256) | ☐ |
| FR-J04 | Each entry (except first) has `previous_hash` linking to prior | Forms a hash chain | ☐ |
| FR-J05 | `GET /api/v1/audit/verify` on untampered log | `{"valid": true, "total_entries": N}` | ☐ |
| FR-J06 | Manually tamper a DB row then call `/audit/verify` | `{"valid": false, "tampered_entries": [...]` | ☐ |
| FR-J07 | Severity levels are correct: login=`info`, peer_revoke=`critical` | Spot-check a few entries | ☐ |
| FR-J08 | `actor_username` is set correctly (not null for user actions) | Auth'd user's username in log | ☐ |

```bash
# List audit logs
curl -s "http://localhost:8000/api/v1/audit/logs?limit=10" \
  -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# Verify chain
curl -s http://localhost:8000/api/v1/audit/verify \
  -H "Authorization: Bearer $TOKEN"

# Tamper test (direct DB manipulation)
docker compose exec postgres psql -U vpnadmin -d wg_control_plane \
  -c "UPDATE audit_logs SET description='TAMPERED' WHERE id=(SELECT id FROM audit_logs LIMIT 1);"

# Now verify — should show tampered
curl -s http://localhost:8000/api/v1/audit/verify \
  -H "Authorization: Bearer $TOKEN"

# Restore (fix the DB for further tests)
docker compose down -v && docker compose up -d
```

---

## 5. RBAC — Functional Requirements

> Check `.env` / user seeds for role assignments. Test with accounts of each role.

| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| FR-K01 | `super_admin` can create peers | 201 Created | ☐ |
| FR-K02 | `admin` can suspend/restore peers | 200 OK | ☐ |
| FR-K03 | `viewer` can GET peers and audit logs | 200 OK | ☐ |
| FR-K04 | `viewer` cannot create peers | 403 Forbidden | ☐ |
| FR-K05 | `viewer` cannot revoke peers | 403 Forbidden | ☐ |
| FR-K06 | Unauthenticated request to any `/api/v1/*` route | 401 Unauthorized | ☐ |

---

## 6. Security — Non-Functional Requirements

### 6.1 Transport Security
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| NFR-S01 | Response contains `X-Content-Type-Options: nosniff` | Check response headers | ☐ |
| NFR-S02 | Response contains `X-Frame-Options: DENY` | Check response headers | ☐ |
| NFR-S03 | Response contains `X-XSS-Protection` header | Check response headers | ☐ |
| NFR-S04 | `Content-Security-Policy` header present | Check response headers | ☐ |

```bash
curl -sI http://localhost:8000/api/v1/auth/login | grep -iE "x-frame|x-content|csp|x-xss|strict"
```

### 6.2 JWT Security
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| NFR-S05 | JWT uses HS256 algorithm | Decode header: `alg=HS256` | ☐ |
| NFR-S06 | Access token expires in 15 minutes | Decode payload: `exp - iat == 900` | ☐ |
| NFR-S07 | Refresh token expires in 24 hours | Decode payload: `exp - iat == 86400` | ☐ |
| NFR-S08 | Submitting `{"alg":"none"}` JWT is rejected | 401 Unauthorized (alg:none attack blocked) | ☐ |
| NFR-S09 | JWT contains no sensitive fields (password hash etc.) | Decode payload — only `sub`, `role`, `type`, `exp`, `iat`, `jti` | ☐ |

```bash
# Decode JWT (base64 decode middle chunk)
echo $TOKEN | cut -d. -f2 | base64 -d 2>/dev/null | python3 -m json.tool
```

### 6.3 Input Validation
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| NFR-S10 | SQL injection in username field | 401 (query parameterized — no injection) | ☐ |
| NFR-S11 | XSS payload in peer name | Stored escaped, returned as literal string | ☐ |
| NFR-S12 | Public key with 1000 chars | 422 / 400 (length validation) | ☐ |
| NFR-S13 | Negative limit/offset in pagination | 422 or clamped to 0 | ☐ |

### 6.4 Encryption at Rest
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| NFR-S14 | WireGuard public keys are encrypted in DB | `SELECT public_key FROM peers LIMIT 1` — value is Fernet ciphertext (not plaintext base64 key) | ☐ |
| NFR-S15 | Password hashes use bcrypt | `SELECT password_hash FROM users LIMIT 1` — starts with `$2b$` | ☐ |

```bash
docker compose exec postgres psql -U vpnadmin -d wg_control_plane \
  -c "SELECT name, public_key, LEFT(password_hash,10) FROM peers LEFT JOIN users ON TRUE LIMIT 3;"
```

### 6.5 Rate Limiting
| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| NFR-S16 | 6th login attempt within 1 minute | 429 Too Many Requests | ☐ |
| NFR-S17 | 61st API request within 1 minute | 429 Too Many Requests | ☐ |

```bash
# Spam login endpoint
for i in {1..6}; do
  curl -s -o /dev/null -w "Request $i: %{http_code}\n" \
    -X POST http://localhost:8000/api/v1/auth/login \
    -H "Content-Type: application/json" \
    -d '{"username":"admin","password":"wrong"}'
done
```

---

## 7. Performance — Non-Functional Requirements

| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| NFR-P01 | Login response time under normal load | < 500ms | ☐ |
| NFR-P02 | Peer list (50 peers) loads in | < 200ms | ☐ |
| NFR-P03 | Audit log (100 entries) loads in | < 300ms | ☐ |
| NFR-P04 | WireGuard status response time | < 1s (kernel command) | ☐ |
| NFR-P05 | API handles 10 concurrent requests without error | All 200 OK | ☐ |

```bash
# Time a request
time curl -s http://localhost:8000/api/v1/peers/ \
  -H "Authorization: Bearer $TOKEN" > /dev/null

# Basic concurrent load test
seq 1 10 | xargs -P10 -I{} curl -s -o /dev/null -w "%{http_code} %{time_total}s\n" \
  http://localhost:8000/api/v1/peers/ \
  -H "Authorization: Bearer $TOKEN"
```

---

## 8. Infrastructure — Non-Functional Requirements

| # | Test Case | Expected Result | Pass? |
|---|-----------|----------------|-------|
| NFR-I01 | API container does NOT run as root | `docker compose exec api whoami` → `vpnadmin` (not root) | ☐ |
| NFR-I02 | Only allowed sudo commands available | `docker compose exec api sudo wg --help` OK; `sudo bash` DENIED | ☐ |
| NFR-I03 | Container has `NET_ADMIN` capability | `docker compose exec api capsh --print | grep net_admin` | ☐ |
| NFR-I04 | WireGuard config not writable by app user | `ls -la /etc/wireguard/wg0.conf` → owned by root, mode 600 | ☐ |
| NFR-I05 | Postgres not exposed publicly | `docker compose port postgres` → only localhost binding | ☐ |
| NFR-I06 | Redis not exposed publicly | Same as above | ☐ |
| NFR-I07 | `.env` file not served by API | `curl http://localhost:8000/.env` → 404 | ☐ |
| NFR-I08 | API restarts cleanly after `docker compose restart api` | Logs show clean startup, wg0 init is idempotent | ☐ |

```bash
# NFR-I01
docker compose exec api whoami

# NFR-I02
docker compose exec api sudo wg --help     # should work
docker compose exec api sudo bash          # should be denied

# NFR-I08 - idempotent restart
docker compose restart api
docker compose logs api --tail=20
```

---

## 9. Frontend / UI — Design Compliance

### 9.1 Login Screen
| # | Check | Pass? |
|---|-------|-------|
| UI-A01 | Background is `#080b0e` (deepest dark) | ☐ |
| UI-A02 | Login box has border `1px solid #1c2228` | ☐ |
| UI-A03 | Shield SVG logo renders in brand box | ☐ |
| UI-A04 | Step 1 (credentials) shown first, Step 2 (TOTP) hidden | ☐ |
| UI-A05 | After valid credentials with MFA, Step 1 hides, Step 2 appears | ☐ |
| UI-A06 | Error message appears in red box below button on failure | ☐ |
| UI-A07 | Enter key on password field triggers login | ☐ |
| UI-A08 | Enter key on TOTP field triggers MFA verify | ☐ |
| UI-A09 | Button text changes to "Signing in…" during request | ☐ |

### 9.2 Dashboard Shell Layout
| # | Check | Pass? |
|---|-------|-------|
| UI-B01 | Left sidebar exactly 200px wide | ☐ |
| UI-B02 | Sidebar is `#0c1014` with right border `1px solid #1c2228` | ☐ |
| UI-B03 | Topbar is 44px tall, sticky at top | ☐ |
| UI-B04 | Topbar shows breadcrumb: `vpn / <current-page>` | ☐ |
| UI-B05 | Global search input in topbar filters peers when on Peers page | ☐ |
| UI-B06 | User pill shows username + role badge (sa/ad/vi styled) | ☐ |
| UI-B07 | Active sidebar nav item has left border highlight | ☐ |
| UI-B08 | Sidebar footer shows API: online (green dot) + WireGuard status | ☐ |
| UI-B09 | Font throughout is JetBrains Mono | ☐ |
| UI-B10 | Logout button clears tokens and returns to login screen | ☐ |

### 9.3 Overview Page
| # | Check | Pass? |
|---|-------|-------|
| UI-C01 | 4-stat grid: Active Peers / Total Peers / Available IPs / Audit Chain | ☐ |
| UI-C02 | Stat grid has 1px gap separators (not card shadows) | ☐ |
| UI-C03 | Recent audit events list shows last 8 entries | ☐ |
| UI-C04 | WireGuard quick panel populates after brief async load | ☐ |
| UI-C05 | Audit chain shows "✓ intact" (green) or "✗ tampered" (red) | ☐ |

### 9.4 Peers Page
| # | Check | Pass? |
|---|-------|-------|
| UI-D01 | Filter bar: All / active / suspended / revoked / pending_validation / ip_assigned | ☐ |
| UI-D02 | Active filter button has border highlight (`.filter-btn.on`) | ☐ |
| UI-D03 | Table shows: Name, Public Key (truncated), Assigned IP, Status chip, Created | ☐ |
| UI-D04 | Status chips use correct color: active=green, suspended=yellow, revoked=red | ☐ |
| UI-D05 | Clicking a row opens the slide-in peer drawer (animated from right) | ☐ |
| UI-D06 | `⋮` context menu shows: View Details / Suspend / Restore / Revoke (context-aware) | ☐ |
| UI-D07 | Clicking outside context menu closes it | ☐ |
| UI-D08 | Drawer shows: name, ID, assigned IP, status, created, updated, description | ☐ |
| UI-D09 | Drawer shows full public key in code block | ☐ |
| UI-D10 | Drawer footer action buttons match peer status (no "Revoke" on already-revoked) | ☐ |
| UI-D11 | Clicking drawer backdrop closes it | ☐ |
| UI-D12 | Escape key closes drawer | ☐ |
| UI-D13 | "Add Peer" modal validates key length == 44 chars before submitting | ☐ |
| UI-D14 | After successful add, table refreshes automatically | ☐ |

### 9.5 WireGuard Page
| # | Check | Pass? |
|---|-------|-------|
| UI-E01 | Interface card shows: name, status chip, listen port, public key | ☐ |
| UI-E02 | Live peers table shows: public key, allowed IPs, endpoint, Rx, Tx, last handshake | ☐ |
| UI-E03 | Rx column is green, Tx column is slate/cyan | ☐ |
| UI-E04 | Last handshake shows relative time ("2m ago", "5h ago") | ☐ |
| UI-E05 | "Refresh" button re-fetches live data | ☐ |
| UI-E06 | Empty state shown if no peers are connected | ☐ |

### 9.6 Audit Logs Page
| # | Check | Pass? |
|---|-------|-------|
| UI-F01 | Hash chain visualizer renders small square nodes connected by lines | ☐ |
| UI-F02 | "Verify Chain" button turns nodes green (intact) or red (tampered) | ☐ |
| UI-F03 | Severity filter bar: All / info / warning / critical | ☐ |
| UI-F04 | Split view: log list on left, detail panel on right | ☐ |
| UI-F05 | Clicking a log row highlights it and shows detail in right panel | ☐ |
| UI-F06 | Detail panel shows: action, sequence #, severity badge, actor, timestamp, description | ☐ |
| UI-F07 | Detail panel shows hash and prev_hash (truncated) | ☐ |
| UI-F08 | Severity badges: info=grey, warning=yellow, critical=red | ☐ |

---

## 10. Design Phase Architecture Compliance

These map to your system design diagram (Docker Compose + service boundaries).

| # | Diagram Element | Verification | Pass? |
|---|----------------|-------------|-------|
| ARCH-01 | **FastAPI** serves both REST API (`/api/v1/*`) and frontend (`/`, `/static/*`) | `curl http://localhost:8000/` → dashboard HTML | ☐ |
| ARCH-02 | **PostgreSQL** used for: users, peers, ip_pool, audit_logs tables | `docker compose exec postgres psql -U vpnadmin -d wg_control_plane -c "\dt"` | ☐ |
| ARCH-03 | **Redis** used for token blacklist | After logout, `docker compose exec redis redis-cli keys "*"` shows blacklisted JTI | ☐ |
| ARCH-04 | **WireGuard** managed via `wg` / `wg-quick` system commands (no simulation) | API logs show real wg command output | ☐ |
| ARCH-05 | Docker container has `NET_ADMIN` + `SYS_MODULE` capabilities | `docker compose exec api capsh --print` | ☐ |
| ARCH-06 | App process runs as non-root (`vpnctl` user) | `docker compose exec api id` | ☐ |
| ARCH-07 | `/etc/wireguard` mounted as volume (host ↔ container) | Config change on host reflected in container | ☐ |
| ARCH-08 | **CORS** restricted to configured origins (not `*`) | Response headers on cross-origin request | ☐ |
| ARCH-09 | **JWT** blacklist via Redis (not DB) for O(1) logout check | Inspect auth middleware source | ☐ |
| ARCH-10 | **Audit chain**: each log entry HMAC-links to previous | `/audit/verify` returns valid | ☐ |
| ARCH-11 | **Fernet encryption** on sensitive peer data at rest | `crypto.py` uses Fernet with `ENCRYPTION_KEY` from env | ☐ |
| ARCH-12 | **Async** throughout: SQLAlchemy `asyncpg`, `aioredis`, `asyncio.subprocess` | No blocking calls in hot path | ☐ |

---

## Quick Reference — All curl Test Commands

```bash
# Set up
export BASE="http://localhost:8000/api/v1"
export TOKEN=""   # access_token from /auth/mfa/verify

# --- Auth ---
# Login
curl -s -X POST $BASE/auth/login \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"YOUR_PASSWORD"}' | python3 -m json.tool

# Verify chain
curl -s $BASE/audit/verify -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# --- Peers ---
# List
curl -s "$BASE/peers/?limit=10" -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# Create (need real wg pubkey)
PUB=$(wg genkey | wg pubkey)
curl -s -X POST $BASE/peers/ \
  -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" \
  -d "{\"name\":\"test-device\",\"public_key\":\"$PUB\"}" | python3 -m json.tool

# IPAM stats
curl -s $BASE/peers/ipam/stats -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# WireGuard status
curl -s $BASE/wireguard/status -H "Authorization: Bearer $TOKEN" | python3 -m json.tool

# Audit logs
curl -s "$BASE/audit/logs?limit=5" -H "Authorization: Bearer $TOKEN" | python3 -m json.tool
```

---

## Pass/Fail Summary

| Category | Total Tests | Passed | Failed |
|----------|------------|--------|--------|
| Pre-flight | 8 | | |
| Auth — Login | 7 | | |
| Auth — MFA | 8 | | |
| Auth — JWT | 6 | | |
| Auth — Logout | 3 | | |
| Peer CRUD | 8 | | |
| Peer Lifecycle | 7 | | |
| Peer List/Filter | 7 | | |
| IPAM | 4 | | |
| WireGuard | 6 | | |
| Audit Logging | 8 | | |
| RBAC | 6 | | |
| Security — Headers | 4 | | |
| Security — JWT | 5 | | |
| Security — Input | 4 | | |
| Security — Encryption | 2 | | |
| Security — Rate Limiting | 2 | | |
| Performance | 5 | | |
| Infrastructure | 8 | | |
| UI — Login | 9 | | |
| UI — Shell | 10 | | |
| UI — Overview | 5 | | |
| UI — Peers | 14 | | |
| UI — WireGuard | 6 | | |
| UI — Audit | 8 | | |
| Architecture | 12 | | |
| **TOTAL** | **188** | | |

---

*Zero-Trust WireGuard VPN Control Plane*
