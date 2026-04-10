# Zero-Trust WireGuard VPN Control Plane

**CY-4001: Secure Software Design — Assignment 3: Secure Implementation**

A secure, API-driven control plane for managing WireGuard VPN infrastructure. Built with Python/FastAPI, this system replaces manual network setups with an automated pipeline for user provisioning, IP management, and real-time server synchronization — all enforced by a zero-trust security model.

**Group Members:**
- Habib Ahmed (23i-2078)
- Muhammad Akash Waris (23i-2110)
- Abdullah Noman (23i-2012)

---

## Architecture Overview

```
┌─────────────────────────────────────────────────────────┐
│                    Trust Boundary                        │
│  ┌──────────┐   ┌──────────┐   ┌──────────────────┐    │
│  │  FastAPI  │──▶│  Service  │──▶│   PostgreSQL     │    │
│  │  Routes   │   │  Layer    │   │   (Users, Peers, │    │
│  │  + RBAC   │   │          │   │    IPAM, Logs)    │    │
│  └──────────┘   └──────────┘   └──────────────────┘    │
│       │              │                                   │
│       ▼              ▼                                   │
│  ┌──────────┐   ┌──────────┐                            │
│  │  Redis    │   │  WG Sync │──── wg set / wg-quick ───│──▶ WireGuard Server
│  │ (Tokens,  │   │  Agent   │                            │
│  │  Rates)   │   └──────────┘                            │
│  └──────────┘                                            │
│       │                                                  │
│  ┌──────────┐                                            │
│  │  Admin    │◀── JWT Bearer Token                       │
│  │ Dashboard │                                           │
│  └──────────┘                                            │
└─────────────────────────────────────────────────────────┘
```

## Security Features Implemented

### Authentication & Access Control
- **JWT-based authentication** with 15-minute access tokens (HS256 signed)
- **TOTP-based MFA** using pyotp — QR code setup, 3-attempt limit, 5-minute window
- **Account lockout** after 5 failed login attempts (30-minute lock)
- **Role-Based Access Control (RBAC)** — `super_admin`, `admin`, `viewer` roles
- **Token blacklisting** on logout via Redis (prevents token replay)
- **Password hashing** with bcrypt (adaptive cost factor, unique salts)

### Data Protection
- **Fernet encryption** (AES-128-CBC + HMAC-SHA256) for MFA secrets and preshared keys at rest
- **Input validation** on all endpoints — WireGuard key format, IP addresses, usernames, peer names
- **SQL injection prevention** via SQLAlchemy parameterized queries
- **XSS prevention** via HTML escaping in the frontend and Content-Security-Policy headers

### Network & Infrastructure Security
- **Rate limiting** via SlowAPI/Redis — 5 req/min on login, 60 req/min on API
- **Security headers** on every response (HSTS, CSP, X-Frame-Options, X-Content-Type-Options)
- **CORS restriction** to configured origins only
- **Generic error messages** — no username enumeration, no stack trace leakage
- **Shell injection prevention** — all `wg` commands use argument lists, never `shell=True`

### Audit & Integrity
- **Tamper-proof audit logs** — HMAC-SHA256 signed, hash-chained (blockchain-style)
- **Append-only log model** — no UPDATE or DELETE operations on audit_logs table
- **Integrity verification** endpoint detects modified, deleted, or inserted entries
- **Every security event logged** — logins, failures, peer changes, revocations

### VPN Peer Management
- **Peer lifecycle state machine** — `pending_validation` → `ip_assigned` → `active` → `suspended`/`revoked` → `archived`
- **Deterministic IPAM** with row-level locking (SELECT ... FOR UPDATE SKIP LOCKED)
- **Zero-trust revocation** — immediate removal from WireGuard, no grace period
- **Suspension with IP reservation** — blocks traffic but preserves IP for restoration
- **Real WireGuard commands** — `wg set`, `wg-quick save` for live server sync

---

## Tech Stack

| Component | Technology |
|-----------|------------|
| Backend | Python 3.11+ / FastAPI |
| Database | PostgreSQL (async via asyncpg) |
| Cache | Redis (token blacklist, rate limiting) |
| ORM | SQLAlchemy 2.0 (async) |
| Auth | python-jose (JWT), pyotp (TOTP), passlib (bcrypt) |
| Encryption | cryptography (Fernet) |
| VPN | WireGuard (wg/wg-quick CLI) |
| Frontend | Bootstrap 5, vanilla JavaScript |
| Testing | pytest, pytest-asyncio |

---

## Project Structure

```
wireguard-vpn-control-plane/
├── main.py                          # Application entry point
├── requirements.txt                 # Python dependencies
├── .env.example                     # Environment variable template
├── .gitignore                       # Git ignore rules
├── Dockerfile                       # Container definition
├── docker-compose.yml               # Full stack orchestration
│
├── config/
│   └── security_config.py           # Central security settings (from .env)
│
├── src/
│   ├── models/                      # SQLAlchemy ORM models
│   │   ├── database.py              # Engine, session factory, init
│   │   ├── user.py                  # Admin user model
│   │   ├── peer.py                  # VPN peer model + lifecycle states
│   │   ├── ip_pool.py              # IPAM allocation model
│   │   └── audit_log.py            # Tamper-proof audit log model
│   │
│   ├── services/                    # Business logic layer
│   │   ├── auth_service.py          # JWT, MFA, account management
│   │   ├── peer_service.py          # Peer CRUD + state machine
│   │   ├── ipam_service.py          # IP allocation with locking
│   │   ├── audit_service.py         # Hash-chained audit logging
│   │   ├── wireguard_service.py     # Real wg command execution
│   │   └── redis_service.py         # Token blacklist, MFA tracking
│   │
│   ├── middleware/                   # Security middleware
│   │   ├── auth_middleware.py        # JWT verification + RBAC
│   │   └── security_headers.py      # HTTP security headers
│   │
│   ├── controllers/
│   │   └── schemas.py               # Pydantic request/response models
│   │
│   ├── routes/                      # API endpoint definitions
│   │   ├── auth_routes.py           # /api/v1/auth/*
│   │   ├── peer_routes.py           # /api/v1/peers/*
│   │   ├── audit_routes.py          # /api/v1/audit/*
│   │   └── wireguard_routes.py      # /api/v1/wireguard/*
│   │
│   └── utils/                       # Security utilities
│       ├── crypto.py                # Password hashing, encryption, HMAC
│       └── validators.py            # Input validation (keys, IPs, etc.)
│
├── frontend/                        # Admin dashboard
│   ├── templates/
│   │   └── dashboard.html           # Single-page admin interface
│   └── static/
│       ├── css/dashboard.css
│       └── js/dashboard.js          # API client (tokens in memory)
│
├── tests/                           # Test suite
│   ├── test_validators.py           # Input validation tests
│   └── test_auth.py                 # Crypto and auth tests
│
└── docs/
    └── SECURITY.md                  # Security design document
```

---

## Setup & Installation

### Prerequisites
- Python 3.11+
- PostgreSQL 14+
- Redis 7+
- WireGuard (`wg` and `wg-quick` commands available)

### Quick Start

```bash
# 1. Clone the repository
git clone <repo-url>
cd wireguard-vpn-control-plane

# 2. Create virtual environment
python -m venv venv
source venv/bin/activate  # Linux/Mac
# venv\Scripts\activate   # Windows

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment
cp .env.example .env
# Edit .env with your database, Redis, and secret values

# 5. Generate secure keys
python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
# Put the output as ENCRYPTION_KEY in .env

python -c "import secrets; print(secrets.token_hex(64))"
# Put the output as JWT_SECRET_KEY in .env

python -c "import secrets; print(secrets.token_hex(32))"
# Put the output as AUDIT_LOG_HMAC_KEY in .env

# 6. Start PostgreSQL and Redis
# (Ensure they're running on the ports specified in .env)

# 7. Run the application
python main.py

# 8. Access the dashboard
# Open http://localhost:8000 in your browser
# Default login: admin / Admin@SecureVPN2026!
```

### Docker Deployment

```bash
docker-compose up -d
```

---

## API Endpoints

### Authentication
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| POST | `/api/v1/auth/login` | Login (password) | No |
| POST | `/api/v1/auth/mfa/verify` | MFA verification | No (uses MFA token) |
| POST | `/api/v1/auth/refresh` | Refresh access token | No (uses refresh token) |
| POST | `/api/v1/auth/logout` | Logout + blacklist token | Yes |
| POST | `/api/v1/auth/register` | Create new admin | Yes (super_admin) |
| POST | `/api/v1/auth/mfa/setup` | Enable MFA | Yes |

### Peer Management
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/api/v1/peers/` | List peers | Yes (viewer+) |
| POST | `/api/v1/peers/` | Create peer | Yes (admin+) |
| GET | `/api/v1/peers/{id}` | Get peer details | Yes (viewer+) |
| POST | `/api/v1/peers/{id}/revoke` | Revoke peer access | Yes (admin+) |
| POST | `/api/v1/peers/{id}/suspend` | Suspend peer | Yes (admin+) |
| POST | `/api/v1/peers/{id}/restore` | Restore suspended peer | Yes (admin+) |
| GET | `/api/v1/peers/ipam/stats` | IP pool statistics | Yes (viewer+) |

### Audit Logs
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/api/v1/audit/logs` | List audit entries | Yes (viewer+) |
| GET | `/api/v1/audit/verify` | Verify log integrity | Yes (admin+) |

### WireGuard
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/api/v1/wireguard/status` | Interface status | Yes (admin+) |

### System
| Method | Endpoint | Description | Auth Required |
|--------|----------|-------------|---------------|
| GET | `/health` | Health check | No |
| GET | `/api/docs` | Swagger UI (dev only) | No |

---

## Running Tests

```bash
# Run all tests
pytest tests/ -v

# Run specific test file
pytest tests/test_validators.py -v
pytest tests/test_auth.py -v
```

---

## Mapping to Assignment 2 Design

| A2 Requirement | Implementation |
|----------------|----------------|
| FR1/NFR1 — Login + encryption | TLS + bcrypt + account lockout |
| FR2/NFR2 — MFA with timeout | TOTP with 5-min window, 3 attempts |
| FR3/NFR3 — Secure session tokens | JWT 15-min access tokens, HttpOnly concept |
| FR4/NFR4 — Admin peer management + validation | RBAC + WG key format validation |
| FR5/NFR5 — Unique IP assignment | SELECT FOR UPDATE SKIP LOCKED |
| FR6/NFR6 — Sync to VPN servers | Real wg set/wg-quick commands |
| FR7/NFR7 — Instant revocation | Synchronous wg peer remove |
| FR8/NFR8 — Suspend/restore | Status toggle with IP reservation |
| FR9/NFR9 — Key rotation | key_rotation_pending state + grace period |
| FR10/NFR10 — Tamper-proof logs | HMAC-SHA256 + hash chain |
| FR11/NFR11 — Log verification | Integrity check endpoint |
| FR12/NFR12 — Security scanning | SAST pipeline ready (see docs) |
| FR13/NFR13 — RBAC | Role-based middleware on every route |
| FR14/NFR14 — Rate limiting | SlowAPI + Redis rate limiter |

---

## License

This project was developed for CY-4001 Secure Software Design at FAST-NUCES.
For academic use only.
