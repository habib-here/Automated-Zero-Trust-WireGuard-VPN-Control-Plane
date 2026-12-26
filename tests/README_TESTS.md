# Pytest Integration Tests

Comprehensive integration test suite for the Zero-Trust WireGuard VPN Control Plane FastAPI backend. Tests are organized by endpoint and feature, with full coverage of authentication, peer management, audit logging, security, and WireGuard integration.

## Test Structure

```
tests/
├── conftest.py              # Shared fixtures and pytest configuration
├── test_api_auth.py         # Authentication endpoints (login, MFA, JWT, refresh, logout)
├── test_api_peers.py        # Peer management (create, list, lifecycle, IPAM)
├── test_api_audit.py        # Audit logging (list logs, chain verification)
├── test_audit_concurrency.py  # Audit logging under load, tampering, failed writes
├── test_audit_attacks.py    # Attacks on the audit log and its checkpoints
├── test_sign_in_attacks.py  # Lockouts, guessing, reuse of one-time codes
├── test_api_wireguard.py    # WireGuard status endpoint
├── test_api_security.py     # Security headers, input validation, RBAC, JWT attacks
├── test_auth.py             (legacy)
├── test_validators.py       (legacy)
└── README_TESTS.md          # This file
```

## Test Coverage

### 1. Authentication (test_api_auth.py) — 30+ tests

- **TestLogin**: Valid credentials, wrong password, non-existent user, empty fields, SQL injection
- **TestMFA**: Invalid/expired tokens, invalid TOTP codes (setup-dependent)
- **TestJWT**: Protected endpoints with valid/invalid/missing/tampered tokens
- **TestRefresh**: Valid/invalid refresh tokens, access token as refresh (error)
- **TestLogout**: Token blacklisting, token reuse after logout
- **TestRegistration**: Create viewer/admin, RBAC enforcement, duplicate username, weak password
- **TestTokenSecurity**: alg:none attacks, missing sub claim

### 2. Peer Management (test_api_peers.py) — 40+ tests

- **TestCreatePeer**: Valid creation, duplicate name/key, invalid key format, missing fields
- **TestListPeers**: List all, pagination (limit/offset), status filtering, invalid filters
- **TestGetPeer**: Existing/non-existent peer, unauthorized access
- **TestPeerLifecycle**: suspend → restore, revoke transitions, invalid state transitions
- **TestIPAM**: Pool statistics, IP allocation on create, IP release on revoke, IP reserved on suspend

### 3. Audit Logging (test_api_audit.py) — 20+ tests

- **TestAuditLogs**: List logs, pagination, filtering by action/severity, field validation
- **TestAuditChain**: Chain verification, hash continuity, immutability enforcement

Under load (test_audit_concurrency.py) — 12 tests:

- **TestConcurrentAuditWrites**: Simultaneous requests and separate processes, one record per action
- **TestTamperDetection**: Altered and deleted entries, and how an old concurrency gap differs
- **TestFailedAuditWrite**: Nothing is saved when the audit entry can't be written

Attacks (test_audit_attacks.py) — 31 tests that change, delete and roll back the log in a
database of their own, kill a worker in the middle of a write, and check the log offline.

These also connect to PostgreSQL directly. The address comes from `DATABASE_URL`, with the
host `postgres` replaced by `localhost`. Set `TEST_DATABASE_URL` if yours differs, for example
port 5433 with `docker-compose.yml`.

### 4. WireGuard Status (test_api_wireguard.py) — 10+ tests

- **TestWireGuardStatus**: Status structure, peer count accuracy, active/suspended peer tracking

### 5. Security (test_api_security.py) — 35+ tests

- **TestSecurityHeaders**: X-Content-Type-Options, X-Frame-Options, CSP, HSTS, Cache-Control
- **TestInputValidation**: XSS payloads, SQL injection, oversized inputs, null bytes
- **TestRBAC**: Viewer/admin permission enforcement
- **TestUnauthorizedAccess**: Missing/invalid/expired/tampered tokens
- **TestJWTAttacks**: alg:none, algorithm confusion, missing exp claim

## Prerequisites

### System Requirements

- **WireGuard Tools**: Required for generating test public keys
  ```bash
  # Linux
  sudo apt-get install wireguard-tools
  
  # macOS
  brew install wireguard-tools
  ```

- **Python 3.10+** with dependencies
  ```bash
  pip install -r requirements.txt
  ```

### Environment

- **FastAPI Server**: Must be running on `http://localhost:8000` (configurable via `BASE_URL` env var)
  ```bash
  # Terminal 1: Start the API
  docker-compose up -d
  
  # Or locally:
  uvicorn main:app --reload
  ```

- **Default Admin**: username=`admin`, password=`Admin@SecureVPN2026!` (created at startup)

## Running Tests

### All Tests

```bash
pytest tests/ -v
```

### Specific Test File

```bash
pytest tests/test_api_auth.py -v
pytest tests/test_api_peers.py -v
```

### Specific Test Class

```bash
pytest tests/test_api_auth.py::TestLogin -v
```

### Specific Test

```bash
pytest tests/test_api_auth.py::TestLogin::test_login_valid_admin -v
```

### With Markers

```bash
# All API tests
pytest -m api -v

# Skip if server unavailable
pytest -m "api and not skip_no_server" -v
```

### Show Output

```bash
pytest tests/ -v -s                # Show print statements
pytest tests/ -v --tb=short        # Shorter traceback
pytest tests/ -v --tb=long         # Full traceback
```

### Coverage Report

```bash
pip install pytest-cov
pytest tests/ --cov=src --cov-report=html
open htmlcov/index.html
```

### Parallel Execution

```bash
pip install pytest-xdist
pytest tests/ -n 4                 # Run 4 tests in parallel
```

### Async Debugging

```bash
pytest tests/ -v --asyncio-mode=auto --tb=short
```

## Configuration

### Environment Variables

```bash
# API base URL (default: http://localhost:8000)
export BASE_URL=http://localhost:8000

# Log level
export LOG_LEVEL=DEBUG

# Run tests
pytest tests/ -v
```

### pytest.ini (Optional)

```ini
[pytest]
asyncio_mode = auto
markers =
    api: API integration test
    skip_no_server: Skip if server unavailable
python_files = test_*.py
python_classes = Test*
python_functions = test_*
```

## Fixtures

All fixtures are in `conftest.py`. They are auto-discovered by pytest.

### Session-Scoped (Shared Across All Tests)

- **`client`**: `httpx.AsyncClient` connected to API base URL
- **`admin_token`**: JWT access token for default admin account
- **`admin_headers`**: HTTP headers with admin Bearer token
- **`viewer_token`**: JWT access token for auto-registered viewer account
- **`viewer_headers`**: HTTP headers with viewer Bearer token

### Function-Scoped (Fresh for Each Test)

- **`test_peer`**: Creates a peer with real WireGuard key, yields peer dict, cleans up via revoke
- **`another_test_peer`**: Additional peer fixture for multi-peer tests

### Utilities

- **`wg_pubkey()`**: Generate real WireGuard public key via subprocess
  - Runs: `wg genkey | wg pubkey`
  - Returns: 44-character base64 string
  - Raises: `RuntimeError` if WireGuard not installed

## Test Design Principles

### Isolation

- **No Shared State**: Each test fixture creates fresh resources (unique UUIDs)
- **Cleanup**: Peers are revoked after test completes
- **Async-Safe**: Uses pytest-asyncio with `asyncio_mode = "auto"`

### Security Testing

- **No Hardcoded Secrets**: Credentials from environment or fixtures
- **Injection Testing**: SQL injection, XSS, null bytes treated as literals
- **JWT Attacks**: alg:none, algorithm confusion, missing claims
- **RBAC Validation**: Viewer/admin/super_admin role enforcement

### Error Handling

- **Generic Messages**: Verify error messages don't leak information
- **Status Codes**: Strict assertion of expected HTTP status codes
- **Graceful Degradation**: Tests skip if server unavailable

## Common Test Patterns

### Test a Valid Request

```python
async def test_something_valid(self, client: httpx.AsyncClient, admin_headers: Dict[str, str]):
    response = await client.post(
        "/api/v1/endpoint",
        headers=admin_headers,
        json={"key": "value"},
    )
    assert response.status_code == 200  # or 201
    data = response.json()
    assert "expected_field" in data
```

### Test Error Handling

```python
async def test_something_invalid(self, client: httpx.AsyncClient):
    response = await client.post(
        "/api/v1/endpoint",
        json={"invalid": "data"},
    )
    assert response.status_code == 400  # or 422
    assert "error message" in response.json()["detail"]
```

### Test RBAC

```python
async def test_viewer_cannot_create(self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]):
    response = await client.post(
        "/api/v1/peers/",
        headers=viewer_headers,
        json={"data": "value"},
    )
    assert response.status_code in [401, 403]
```

### Test with Fixture

```python
async def test_with_peer(self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict):
    # test_peer is automatically created and cleaned up
    response = await client.get(
        f"/api/v1/peers/{test_peer['id']}",
        headers=admin_headers,
    )
    assert response.status_code == 200
```

## Troubleshooting

### "API server not running at http://localhost:8000"

**Solution**: Start the API server
```bash
docker-compose up -d
# or
uvicorn main:app --reload
```

### "WireGuard not installed"

**Solution**: Install WireGuard tools
```bash
sudo apt-get install wireguard-tools    # Linux
brew install wireguard-tools             # macOS
```

### "Default admin not found"

**Solution**: Check API logs and restart server to recreate admin
```bash
docker-compose logs api
docker-compose restart api
```

### "Tests timeout"

**Solution**: Increase timeout or check server performance
```bash
pytest tests/ -v --timeout=30
```

### "Token expired during test run"

**Solution**: Fixtures refresh tokens for each test
- Use `viewer_headers`/`admin_headers` fixtures
- Don't reuse tokens across tests
- Check JWT expiry time in config

## Continuous Integration

### GitHub Actions Example

```yaml
name: Integration Tests

on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    services:
      postgres:
        image: postgres:15
        env:
          POSTGRES_PASSWORD: testpass
      redis:
        image: redis:7
      api:
        image: wg-vpn-control-plane:latest
        ports:
          - 8000:8000

    steps:
      - uses: actions/checkout@v3
      - uses: actions/setup-python@v4
        with:
          python-version: '3.10'
      
      - name: Install WireGuard
        run: sudo apt-get install -y wireguard-tools

      - name: Install dependencies
        run: pip install -r requirements.txt

      - name: Run tests
        run: pytest tests/ -v --tb=short
```

## Performance Notes

- **First Run**: ~30-60 seconds (includes server startup check, fixture setup)
- **Typical Run**: ~15-30 seconds (depends on API response time)
- **Parallel Mode**: ~5-10 seconds with `-n 4`

## Key Test Features

✅ **Comprehensive**: 135+ tests covering all major endpoints  
✅ **Async-Native**: Full support for async/await with pytest-asyncio  
✅ **Real WireGuard Keys**: Generate actual valid keys, not mocks  
✅ **RBAC Enforcement**: Validates viewer/admin/super_admin permissions  
✅ **Security-Focused**: SQL injection, XSS, JWT attacks, header validation  
✅ **Isolated Tests**: Each test creates unique resources, no state pollution  
✅ **Auto-Cleanup**: Fixtures automatically clean up created resources  
✅ **Graceful Degradation**: Skips tests if server unavailable  
✅ **Well-Documented**: Clear test names, docstrings, and assertions  
✅ **Production-Ready**: Tests match real-world API usage patterns

## Additional Resources

- [pytest Documentation](https://docs.pytest.org/)
- [pytest-asyncio Documentation](https://github.com/pytest-dev/pytest-asyncio)
- [httpx Documentation](https://www.python-httpx.org/)
- [FastAPI Testing Guide](https://fastapi.tiangolo.com/advanced/testing-dependencies/)
- [WireGuard Documentation](https://www.wireguard.com/quickstart/)
