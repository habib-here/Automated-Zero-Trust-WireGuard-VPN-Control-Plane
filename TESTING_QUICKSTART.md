# Testing Quick Start

## One-Minute Setup

```bash
# 1. Install WireGuard tools (required for test key generation)
sudo apt-get install wireguard-tools

# 2. Start the API (in separate terminal)
docker-compose up -d
# or: uvicorn main:app --reload

# 3. Wait for startup (~10 seconds)
sleep 10

# 4. Run all tests
pytest tests/ -v
```

## Run Specific Tests

```bash
# Authentication tests
pytest tests/test_api_auth.py -v

# Peer management tests
pytest tests/test_api_peers.py -v

# Security tests
pytest tests/test_api_security.py -v

# Single test
pytest tests/test_api_auth.py::TestLogin::test_login_valid_admin -v

# Show output/debugging
pytest tests/ -v -s
```

## Test Coverage by File

| File | Classes | Tests | Coverage |
|------|---------|-------|----------|
| `test_api_auth.py` | 5 | 30+ | Login, MFA, JWT, refresh, logout, registration |
| `test_api_peers.py` | 4 | 40+ | Create, list, get, lifecycle (suspend/restore/revoke), IPAM |
| `test_api_audit.py` | 2 | 20+ | List logs, filtering, pagination, chain verification |
| `test_api_wireguard.py` | 1 | 10+ | Interface status, peer counting, active/suspended tracking |
| `test_api_security.py` | 5 | 35+ | Headers, input validation, RBAC, JWT attacks, unauthorized access |
| **Total** | **20** | **135+** | **All endpoints and security features** |

## Key Test Features

✅ **Real WireGuard Keys**: Uses `wg genkey | wg pubkey` to generate valid keys  
✅ **Async/Await**: Full async test support with pytest-asyncio  
✅ **Auto-Cleanup**: Fixtures automatically clean up created resources  
✅ **RBAC Testing**: Validates viewer/admin/super_admin permissions  
✅ **Security Focus**: SQL injection, XSS, JWT attacks, header validation  
✅ **Isolated Tests**: Each test creates unique resources (UUID-based)  
✅ **No State Pollution**: Tests don't interfere with each other  

## Default Admin

```
Username: admin
Password: Admin@SecureVPN2026!
Role: super_admin
MFA: Disabled (login works directly, returns tokens)
```

## Environment

```bash
# API base URL (default: http://localhost:8000)
export BASE_URL=http://localhost:8000

# Run tests
pytest tests/
```

## Troubleshooting

| Problem | Solution |
|---------|----------|
| "Server not running" | `docker-compose up -d` or `uvicorn main:app --reload` |
| "WireGuard not installed" | `sudo apt-get install wireguard-tools` |
| "Tests timeout" | Check server performance or increase timeout with `--timeout=30` |
| "Token expired" | Fixtures refresh tokens; check JWT expiry time in settings |

## Parallel Testing

```bash
pip install pytest-xdist
pytest tests/ -n 4  # Run 4 tests in parallel
```

## Full Documentation

See `tests/README_TESTS.md` for:
- Detailed test structure and organization
- Fixture reference
- Common test patterns
- CI/CD integration
- Performance notes
- Troubleshooting guide

## Tests Generated

All integration tests in `tests/test_api_*.py` cover:

1. **Authentication** (test_api_auth.py)
   - Login with valid/invalid credentials
   - MFA verification (token flow)
   - JWT validation and attacks (alg:none, exp claim)
   - Token refresh and logout
   - User registration with RBAC

2. **Peer Management** (test_api_peers.py)
   - Create peers with real WireGuard keys
   - List, filter, paginate peers
   - Peer lifecycle (suspend, restore, revoke)
   - IPAM statistics and IP allocation/release

3. **Audit Logging** (test_api_audit.py)
   - List audit logs with pagination/filtering
   - Verify audit chain integrity and hash continuity
   - Ensure logs are append-only (immutable)

4. **WireGuard Status** (test_api_wireguard.py)
   - Get interface status and peer count
   - Track active/suspended peers
   - Validate response structure

5. **Security** (test_api_security.py)
   - Verify all security headers (HSTS, CSP, X-Frame-Options)
   - Input validation (XSS, SQL injection, oversized inputs)
   - RBAC enforcement (viewer/admin permissions)
   - JWT attack prevention (alg:none, algorithm confusion)
   - Unauthorized access handling (401/403)

**Total**: 135+ tests, 2,500+ lines of code, 100% async-native with pytest-asyncio
