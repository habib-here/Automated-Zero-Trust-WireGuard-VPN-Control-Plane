# Security Design Document

**Zero-Trust WireGuard VPN Control Plane**

This document maps the security architecture implemented in code to the threat model and UMLsec design.

---

## 1. Authentication Security

### 1.1 Password Storage
- **Algorithm:** bcrypt via passlib
- **Location:** `src/utils/crypto.py` → `hash_password()`, `verify_password()`
- **Why bcrypt:** Adaptive cost factor makes brute-force prohibitively expensive. Each hash includes a unique random salt, preventing rainbow table attacks. passlib's `CryptContext` handles algorithm upgrades transparently.

### 1.2 Two-Factor Authentication (MFA)
- **Algorithm:** TOTP (RFC 6238) via pyotp
- **Location:** `src/services/auth_service.py` → `verify_totp()`, `generate_mfa_secret()`
- **Required for every account:** No account gets a session from a password alone
- **Flow:** Login is a two-step process:
  1. Username + password → returns temporary MFA token (5-minute TTL)
  2. MFA token + 6-digit TOTP code → returns access + refresh JWT tokens
- **First login:** An account without MFA gets a temporary setup token (15-minute TTL) in step 1. It opens only `/mfa/setup` (returns the secret and QR code) and `/mfa/setup/confirm`. A correct first code turns MFA on and completes the login
- **Enforcement:** Access and refresh tokens carry an `mfa` claim that is only added after a correct code. `get_current_user()` and `/refresh` refuse tokens without it
- **Protections:**
  - MFA turns on only after a correct code, so a failed QR scan can't lock a user out
  - MFA secret is encrypted at rest using Fernet (AES-128-CBC) before database storage
  - Maximum 3 TOTP attempts per login session (tracked in Redis)
  - Wrong codes also count towards the account lockout (1.5)
  - Each code works once. A code given to revoke a device may revoke more devices while it is valid
  - 5-minute window for MFA completion, enforced via JWT expiry on MFA token
  - `valid_window=1` allows 30-second clock skew tolerance

### 1.3 JWT Token Management
- **Library:** PyJWT (JSON Web Token signing)
- **Location:** `src/services/auth_service.py`
- **Access token:** 15-minute lifetime, contains `sub` (user ID), `role` and `mfa`
- **Refresh token:** 24-hour lifetime, used only to obtain new access tokens
- **Blacklisting:** On logout, the access token is added to Redis with TTL matching its remaining lifetime. Every authenticated request checks the blacklist.

### 1.4 Session Management (httpOnly Cookies)
- **Location:** `src/routes/auth_routes.py` → `_set_auth_cookies()`, `_clear_auth_cookies()`; `src/middleware/auth_middleware.py`
- **Mechanism:** After successful login (or MFA verification), the server sets two httpOnly cookies:

  | Cookie | Flags | Purpose |
  |--------|-------|---------|
  | `access_token` | `httpOnly`, `SameSite=strict`, `Secure` (production), 15-min TTL | Authenticated API requests |
  | `refresh_token` | `httpOnly`, `SameSite=strict`, `Secure` (production), 24-hour TTL | Silent token renewal |

- **Why httpOnly:** JavaScript cannot read httpOnly cookies — even if XSS executes in the browser, the attacker cannot exfiltrate the token. This directly mitigates the XSS token theft threat in the security design (§5.2 / §7).
- **SameSite=strict:** Cookies are never sent on cross-site requests, eliminating CSRF risk without a separate CSRF token.
- **Secure flag:** Set to `True` when `APP_ENV=production` — cookies are only transmitted over HTTPS. In development (HTTP), the flag is omitted so local testing works without TLS.
- **Dual-mode authentication:** `src/middleware/auth_middleware.py` checks the `access_token` cookie first. If absent, it falls back to the `Authorization: Bearer` header — this preserves backward compatibility with API clients and integration tests that use Bearer tokens directly.
- **Logout:** `POST /api/v1/auth/logout` calls `_clear_auth_cookies()` which issues `delete_cookie()` for both tokens (sets `Max-Age=0`), immediately invalidating the browser session. The access token is also added to the Redis blacklist.
- **No client-side token storage:** The browser never sees raw token strings — the dashboard's JavaScript makes requests with `credentials: 'include'`, and the httpOnly cookie is attached automatically by the browser.

### 1.5 Account Lockout
- **Location:** `src/services/auth_service.py` → `check_and_handle_lockout()`
- **Threshold:** 5 failed attempts → 30-minute lockout
- **Known devices:** The lockout stops sign-ins from unknown devices only, so a stranger can't lock an admin out. A browser is known after a full sign-in (`src/services/sign_in_guard.py`, [decisions/sign-in.md](decisions/sign-in.md))
- **Tracking:** `failed_login_attempts` and `locked_until` fields on the User model
- **Reset:** Counter resets to zero on successful login

---

## 2. Authorization (RBAC)

### 2.1 Role Hierarchy
- **Location:** `src/middleware/auth_middleware.py`
- **Roles:** `super_admin` > `admin` > `viewer`
- **Enforcement:** `require_role()` dependency factory creates FastAPI dependencies that check the authenticated user's role on every request
- **Principle of Least Privilege:**
  - `viewer`: Can read peers and audit logs (GET endpoints only)
  - `admin`: Can create, suspend, revoke, and restore peers
  - `super_admin`: Can manage other admin accounts + all admin capabilities
- **Note:** Role is embedded in the JWT token AND verified against the database on every request — prevents privilege escalation via token manipulation

---

## 3. Input Validation & Injection Prevention

### 3.1 WireGuard Key Validation
- **Location:** `src/utils/validators.py` → `validate_wireguard_key()`
- **Checks:** Length (44 chars), base64 format, decoded length (32 bytes), regex pattern match
- **Why:** Malformed keys could potentially inject commands when passed to `wg set`. We validate BEFORE any system command execution.

### 3.2 SQL Injection Prevention
- **Approach:** All database queries use SQLAlchemy's parameterized query API
- **Example:** `select(User).where(User.username == username)` — the `username` value is always parameterized, never concatenated into the SQL string
- **No raw SQL:** The codebase contains zero raw SQL strings

### 3.3 Command Injection Prevention
- **Location:** `src/services/wireguard_service.py` → `_run_command()`
- **Approach:** All system commands use `asyncio.create_subprocess_exec()` with argument lists
- **Example:** `["wg", "set", "wg0", "peer", public_key, "allowed-ips", "10.10.0.5/32"]`
- **Why:** Argument lists bypass shell interpretation entirely — `shell=True` is never used
- **Double protection:** Input is validated by `validate_wireguard_key()` before being passed to any command

### 3.4 XSS Prevention
- **Backend:** Pydantic models validate and constrain all input types and lengths
- **Frontend:** All user-generated content is escaped via `escapeHtml()` before DOM insertion
- **Headers:** Content-Security-Policy restricts script sources to `'self'` and trusted CDNs

---

## 4. Data Protection

### 4.1 Encryption at Rest
- **Algorithm:** Fernet (AES-128-CBC + HMAC-SHA256) via the `cryptography` library
- **Location:** `src/utils/crypto.py` → `encrypt_data()`, `decrypt_data()`
- **Encrypted fields:** MFA secrets, optional preshared keys
- **Key management:** Encryption key loaded from environment variable — never hardcoded
- **Important:** Private keys are NEVER stored. The system only stores public keys.

### 4.2 Encryption in Transit
- **Requirement:** TLS 1.3 via reverse proxy (nginx/Caddy) in production
- **WireGuard sync:** Local commands on the same host — no network transit needed
- **HSTS header:** `Strict-Transport-Security: max-age=31536000; includeSubDomains`

---

## 5. Tamper-Evident Audit Logging

### 5.1 Hash Chain Design
- **Location:** `src/services/audit_service.py`
- **Signing:** Each log entry is HMAC-SHA256 signed using `compute_hmac()`
- **Chain:** Each entry stores the HMAC hash of the previous entry in `previous_hash`
- **First entry:** Uses `"GENESIS"` as the previous hash value
- **Serialization:** Entries are serialized to deterministic JSON (`sort_keys=True`) before hashing
- **One writer at a time:** Before reading the last entry, a writer takes a PostgreSQL advisory lock that lasts until its transaction ends. This holds across all workers, processes and servers that share the database
- **Saved with the change:** The change and its audit entry are committed in one transaction. If the entry can't be written, the change is not saved and the request fails

### 5.2 Integrity Verification
- **Location:** `src/services/audit_service.py` → `verify_audit_chain()`
- **API endpoint:** `GET /api/v1/audit/verify`
- **Process:**
  1. Fetches all entries ordered by sequence number
  2. For each entry: re-computes HMAC and compares to stored hash
  3. Verifies `previous_hash` matches the HMAC of the prior entry
  4. Checks that the sequence numbers have no gaps
  5. Reports each problem with a reason

| Reason | Meaning |
|--------|---------|
| `invalid_hmac` | The entry was changed after it was written |
| `missing_entry` | One or more entries before this one were deleted |
| `broken_chain` | The entry is intact and no number is missing, but it is linked to an earlier entry than its neighbour |

**`broken_chain` on its own in an older installation.** Earlier versions could link two entries to the same one when requests arrived at the same moment. Those entries keep a valid signature and an unbroken number sequence. Only code that holds `AUDIT_LOG_HMAC_KEY` can produce that, so unless the key has leaked, it points to the old fault and not to tampering. `invalid_hmac` and `missing_entry` never come from the old fault. Past entries are not rewritten, so an old `broken_chain` stays in the report. Note its sequence numbers after upgrading: new ones should not appear.

The old fault could also drop an entry completely, which the chain can't show. For devices, this lists the ones without a creation entry:

```sql
SELECT p.id, p.name, p.created_at FROM peers p
WHERE NOT EXISTS (
  SELECT 1 FROM audit_logs a
  WHERE a.action = 'peer.created' AND a.context->>'peer_id' = p.id::text
);
```

### 5.3 Signed Checkpoints
- **Location:** `src/services/audit_checkpoint.py`. Why it works this way: [decisions/audit-log.md](decisions/audit-log.md)
- **What:** A signed line with the number of entries and the SHA-256 of all of them, saved outside the database in `AUDIT_CHECKPOINT_FILE`. In Docker that is its own volume
- **When:** Within seconds of a new entry, and once a day when nothing happens
- **What it adds:** Deleted newest entries, an emptied table, an old copy of the database, and entries signed again with a leaked key

| Reason in `/audit/verify` | Meaning |
|--------|---------|
| `missing_newest` | A checkpoint covers more entries than the log has |
| `checkpoint_mismatch` | The entries up to this one are not what they were at `checkpoint_time` |
| `invalid_checkpoint` | The checkpoint file was changed or damaged |

**Keep a copy outside the server.** Someone who controls the server can also change the file on it. Do at least one of these:

- Set `AUDIT_CHECKPOINT_WEBHOOK_URL` to a Slack, Discord or ntfy webhook. The newest checkpoint goes there once an hour, and an alarm at once. It holds no log content
- Collect the container log. The same lines are in it
- Fetch the file from another machine every night:
  `ssh your-server docker exec wg-control-plane cat data/audit-checkpoints.jsonl > checkpoints-$(date +%F).jsonl`

**Check it on your own computer.** After installing, note the `public_key` from `GET /api/v1/audit/verify`. Later, download the log on the Audit Logs page and compare it with your own copy of the checkpoints:

```bash
pip install cryptography
python3 tools/verify_audit_log.py audit-log.jsonl checkpoints-2026-12-26.jsonl --public-key "YOUR_KEY"
```

**When the check fails.** No new checkpoints are saved until you decide what happened.

1. Keep the database and the checkpoint file as they are, and copy both.
2. If you restored a backup yourself, that is the cause. If not, treat it as a break-in. `checkpoint_time` says when the log was still complete.
3. To go on, move the file away and restart: `docker exec wg-control-plane mv data/audit-checkpoints.jsonl data/before-restore.jsonl`. The log records that checkpoints started again.

**Changing `AUDIT_LOG_HMAC_KEY`.** Put the old key into `AUDIT_LOG_HMAC_OLD_KEYS`, set the new one and restart. The public key changes too, so note the new one.

### 5.4 Append-Only Enforcement
- **Application level:** The `audit_service.py` module only contains `INSERT` operations — no `UPDATE` or `DELETE` queries exist for the audit_logs table
- **Database level:** A trigger, created at startup, refuses `UPDATE`, `DELETE` and `TRUNCATE` on the table. The owner of the table or a superuser can switch it off
- **Restricted role (optional):** `tools/restrict_database_role.sql` creates a login for the app that can only read and add audit entries, and can't switch the trigger off

---

## 6. IPAM Security (IP Address Management)

### 6.1 Race Condition Prevention
- **Location:** `src/services/ipam_service.py` → `allocate_ip()`
- **Mechanism:** `SELECT ... FOR UPDATE SKIP LOCKED` — PostgreSQL row-level lock
- **How it works:**
  1. Transaction starts
  2. First available IP row is locked exclusively
  3. Any concurrent transaction attempting to lock the same row skips it
  4. IP is marked as allocated within the same transaction
  5. Transaction commits — lock released
- **Guarantee:** It is mathematically impossible for two peers to receive the same IP

### 6.2 IP Release with Cooldown
- **Location:** `src/services/ipam_service.py` → `release_ip()`
- **Cooldown:** 5 minutes before a released IP can be reassigned
- **Why:** Prevents routing conflicts from stale WireGuard configurations that may still reference the old IP

---

## 7. Threat Mitigations (from the Design Misuse Cases)

| Threat | Mitigation | Code Location |
|--------|------------|---------------|
| Stolen Token Replay | 15-min expiry + Redis blacklist on logout | `auth_service.py`, `redis_service.py` |
| Unauthorized User Injection | RBAC middleware + key format validation | `auth_middleware.py`, `validators.py` |
| IP Address Collision | Row-level database locking | `ipam_service.py` |
| Network Traffic Interception | TLS 1.3 (reverse proxy) + HSTS header | `security_headers.py` |
| Log Deletion/Alteration | HMAC signing + hash chain + append-only | `audit_service.py` |
| API Overload (DDoS) | SlowAPI rate limiting via Redis | `main.py` |
| Privilege Escalation | Role verification on every request | `auth_middleware.py` |
| Brute-Force Login | Account lockout + rate limiting | `auth_service.py`, `sign_in_guard.py`, `main.py` |
| Locking an admin out on purpose | Known devices | `sign_in_guard.py` |
| Reuse of a one-time code | Each code works once | `sign_in_guard.py` |
| MFA Bypass | 3-attempt limit, 5-min window | `auth_routes.py`, `redis_service.py` |

---

## 8. Security Configuration Checklist

Before deploying to production:

- [ ] Generate strong `JWT_SECRET_KEY` (64 hex bytes via `openssl rand -hex 64`)
- [ ] Generate `ENCRYPTION_KEY` using `Fernet.generate_key()`
- [ ] Generate `AUDIT_LOG_HMAC_KEY` (32 hex bytes)
- [ ] Set `APP_ENV=production` and `APP_DEBUG=false`
- [ ] Configure TLS termination via reverse proxy (nginx/Caddy)
- [ ] Restrict PostgreSQL to localhost or encrypted connections
- [ ] Set Redis `requirepass` and bind to localhost
- [ ] Send audit checkpoints to another system, or fetch them regularly (section 5.3)
- [ ] Give the app its own database role with `tools/restrict_database_role.sql`
- [ ] Change default admin password immediately after first login
- [ ] Log in as `admin` right after the first start, so nobody else can set up its MFA
- [ ] Review CORS origins — remove localhost in production
- [ ] Disable Swagger UI (`docs_url=None`, `redoc_url=None`)
