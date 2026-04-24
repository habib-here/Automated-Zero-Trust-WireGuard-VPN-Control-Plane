"""
Shared pytest fixtures for API integration tests.

Fixtures:
- client: httpx.AsyncClient for all tests (FUNCTION-scoped — fresh per test)
- admin_token/admin_headers: Default admin account (function-scoped)
- mfa_admin: Fresh admin user with MFA enabled — returns (headers, totp_secret).
             Required for revoke operations which enforce the 2FA guard.
- viewer_token/viewer_headers: Auto-registered viewer account (function-scoped)
- test_peer: Creates a peer with real WireGuard key, yields, cleans up via revoke
- wg_pubkey(): Generate real WireGuard public key via subprocess
"""

import os
import sys
import subprocess
import pytest
import pytest_asyncio
import httpx
import pyotp
from uuid import uuid4
from typing import Dict, AsyncGenerator, Tuple

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Environment
BASE_URL = os.environ.get("BASE_URL", "http://localhost:8000")
DEFAULT_ADMIN_USERNAME = os.environ.get("ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Admin@SecureVPN2026!")


def wg_pubkey() -> str:
    """
    Generate a real WireGuard public key using wg genkey.
    Returns: 44-character base64 public key
    Raises: RuntimeError if wg command fails or not installed
    """
    try:
        # Generate private key
        privkey = subprocess.run(
            ["wg", "genkey"],
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        ).stdout.strip()

        # Derive public key
        pubkey = subprocess.run(
            ["wg", "pubkey"],
            input=privkey,
            capture_output=True,
            text=True,
            timeout=5,
            check=True,
        ).stdout.strip()

        if len(pubkey) != 44:
            raise RuntimeError(f"Invalid public key length: {len(pubkey)}")

        return pubkey
    except FileNotFoundError:
        raise RuntimeError(
            "WireGuard not installed. Install via: apt-get install wireguard-tools"
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"wg command failed: {e.stderr}")


@pytest.fixture(scope="session", autouse=True)
def check_server_running():
    """
    Check if the API server is running before running any tests.
    Skips all tests if server is not reachable.
    """
    import time
    max_retries = 3
    for attempt in range(max_retries):
        try:
            response = httpx.get(f"{BASE_URL}/health", timeout=2)
            if response.status_code == 200:
                return
        except (httpx.ConnectError, httpx.TimeoutException):
            if attempt < max_retries - 1:
                time.sleep(1)
                continue

    pytest.skip(
        f"API server not running at {BASE_URL}. "
        "Start it with: docker-compose up -d"
    )


# ---------------------------------------------------------------------------
# Token fixtures
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture(scope="function")
async def admin_token() -> str:
    """
    Get JWT access token for default admin account.
    """
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10) as c:
        response = await c.post(
            "/api/v1/auth/login",
            json={
                "username": DEFAULT_ADMIN_USERNAME,
                "password": DEFAULT_ADMIN_PASSWORD,
            },
        )

        if response.status_code != 200:
            pytest.fail(f"Failed to login as admin: {response.text}")

        data = response.json()
        return data["access_token"]


@pytest.fixture(scope="function")
def admin_headers(admin_token: str) -> Dict[str, str]:
    """
    HTTP headers with admin Bearer token.
    """
    return {"Authorization": f"Bearer {admin_token}"}


@pytest_asyncio.fixture(scope="function")
async def viewer_token(admin_headers: Dict[str, str]) -> str:
    """
    Auto-register a viewer user and return its access token.
    """
    viewer_username = f"viewer_{uuid4().hex[:8]}"
    viewer_email = f"{viewer_username}@example.com"
    viewer_password = "ViewerPass@12345"

    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10) as c:
        # Create viewer account via admin
        r = await c.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": viewer_username,
                "email": viewer_email,
                "password": viewer_password,
                "role": "viewer",
            },
        )

        if r.status_code != 201:
            pytest.fail(f"Failed to create viewer user: {r.text}")

        # Login as viewer
        r = await c.post(
            "/api/v1/auth/login",
            json={
                "username": viewer_username,
                "password": viewer_password,
            },
        )

        if r.status_code != 200:
            pytest.fail(f"Failed to login as viewer: {r.text}")

        data = r.json()
        return data["access_token"]


@pytest.fixture(scope="function")
def viewer_headers(viewer_token: str) -> Dict[str, str]:
    """
    HTTP headers with viewer Bearer token.
    """
    return {"Authorization": f"Bearer {viewer_token}"}


# ---------------------------------------------------------------------------
# MFA-enabled admin fixture — required for revoke (2FA guard)
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture(scope="function")
async def mfa_admin(
    admin_headers: Dict[str, str],
) -> AsyncGenerator[Tuple[Dict[str, str], str], None]:
    """
    Create a fresh admin user, enable MFA, and return (auth_headers, totp_secret).

    Why: POST /api/v1/peers/{id}/revoke enforces a 2FA guard — the caller must
    supply a valid live TOTP code.  The default 'admin' account has no MFA
    enrolled, so all revoke operations in tests must go through this fixture.

    Usage in tests:
        async def test_revoke(self, client, test_peer, mfa_admin):
            mfa_headers, totp_secret = mfa_admin
            code = pyotp.TOTP(totp_secret).now()
            await client.post(f"/api/v1/peers/{test_peer['id']}/revoke",
                              headers=mfa_headers, json={"totp_code": code})
    """
    username = f"mfa_adm_{uuid4().hex[:8]}"
    password = "MfaAdmin@Secure99!"
    email = f"{username}@example.com"

    async with httpx.AsyncClient(base_url=BASE_URL, timeout=15) as c:
        # 1. Create a fresh admin user via the existing super_admin
        r = await c.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": username,
                "email": email,
                "password": password,
                "role": "admin",
            },
        )
        if r.status_code != 201:
            pytest.fail(f"mfa_admin fixture: could not create user — {r.text}")

        # 2. Log in to get a Bearer token (MFA not yet enabled — direct login)
        r = await c.post(
            "/api/v1/auth/login",
            json={"username": username, "password": password},
        )
        if r.status_code != 200:
            pytest.fail(f"mfa_admin fixture: login failed — {r.text}")

        token = r.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # 3. Enable MFA — server generates the TOTP secret and returns it once
        r = await c.post("/api/v1/auth/mfa/setup", headers=headers)
        if r.status_code != 200:
            pytest.fail(f"mfa_admin fixture: MFA setup failed — {r.text}")

        totp_secret: str = r.json()["secret"]

    # Yield the auth headers and the raw TOTP secret to the test.
    # The test generates fresh codes via:  pyotp.TOTP(totp_secret).now()
    yield headers, totp_secret
    # Note: the user is left in the DB — it's uniquely named so it won't
    # conflict with other runs, and CI tears the whole stack down afterwards.


# ---------------------------------------------------------------------------
# Function-scoped client fixture
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def client() -> AsyncGenerator[httpx.AsyncClient, None]:
    """
    Function-scoped async HTTP client.
    """
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10) as ac:
        yield ac


# ---------------------------------------------------------------------------
# Peer fixtures
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def test_peer(
    client: httpx.AsyncClient,
    admin_headers: Dict[str, str],
    mfa_admin: Tuple[Dict[str, str], str],
) -> AsyncGenerator[Dict, None]:
    """
    Function-scoped fixture that creates a test peer.

    Cleanup uses mfa_admin because POST /revoke enforces the 2FA guard —
    the default admin has no MFA enrolled and would get a 403.
    """
    pubkey = wg_pubkey()
    peer_name = f"test-peer-{uuid4().hex[:8]}"

    response = await client.post(
        "/api/v1/peers/",
        headers=admin_headers,
        json={
            "name": peer_name,
            "public_key": pubkey,
            "description": "Test peer for integration tests",
        },
    )

    if response.status_code != 201:
        pytest.fail(f"Failed to create test peer: {response.text}")

    peer = response.json()
    peer_id = peer["id"]

    yield peer

    # Cleanup: revoke with live TOTP code (2FA guard)
    mfa_headers, totp_secret = mfa_admin
    try:
        code = pyotp.TOTP(totp_secret).now()
        await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=mfa_headers,
            json={"totp_code": code},
        )
    except Exception:
        pass


@pytest_asyncio.fixture
async def another_test_peer(
    client: httpx.AsyncClient,
    admin_headers: Dict[str, str],
    mfa_admin: Tuple[Dict[str, str], str],
) -> AsyncGenerator[Dict, None]:
    """
    Additional test peer fixture for tests that need multiple peers.
    Cleanup uses mfa_admin for the same reason as test_peer (2FA guard on revoke).
    """
    pubkey = wg_pubkey()
    peer_name = f"test-peer-{uuid4().hex[:8]}"

    response = await client.post(
        "/api/v1/peers/",
        headers=admin_headers,
        json={
            "name": peer_name,
            "public_key": pubkey,
            "description": "Second test peer",
        },
    )

    if response.status_code != 201:
        pytest.fail(f"Failed to create second test peer: {response.text}")

    peer = response.json()
    peer_id = peer["id"]

    yield peer

    # Cleanup: revoke with live TOTP code (2FA guard)
    mfa_headers, totp_secret = mfa_admin
    try:
        code = pyotp.TOTP(totp_secret).now()
        await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=mfa_headers,
            json={"totp_code": code},
        )
    except Exception:
        pass
