"""
Shared pytest fixtures for API integration tests.

Fixtures:
- BASE_URL: API base URL (from env var, default http://localhost:8000)
- client: httpx.AsyncClient for all tests (FUNCTION-scoped — fresh per test)
- admin_token/admin_headers: Default admin account (session-scoped, loop-safe)
- viewer_token/viewer_headers: Auto-registered viewer account (session-scoped, loop-safe)
- test_peer: Creates a peer with real WireGuard key, yields, cleans up via revoke
- wg_pubkey(): Generate real WireGuard public key via subprocess

Architecture note:
  admin_token and viewer_token are session-scoped but use their own internal
  httpx.AsyncClient — they don't depend on the shared `client` fixture. This
  means the session loop can resolve them once and cache plain strings, which
  are loop-independent. The `client` fixture is function-scoped so each test
  gets a fresh client in the same event loop as the test itself.

Markers:
- @pytest.mark.api: All API tests
- @pytest.mark.skip_no_server: Skip if server is not running
"""

import os
import sys
import subprocess
import pytest
import pytest_asyncio
import httpx
from uuid import uuid4
from typing import Dict, AsyncGenerator

# Add project root to path
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Environment
BASE_URL = os.environ.get("BASE_URL", "http://localhost:8000")
DEFAULT_ADMIN_USERNAME = "admin"
DEFAULT_ADMIN_PASSWORD = "Admin@SecureVPN2026!"


def pytest_configure(config):
    """Register custom markers."""
    config.addinivalue_line("markers", "api: API integration test")
    config.addinivalue_line("markers", "skip_no_server: Skip if server unavailable")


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
# Session-scoped token fixtures
# Each creates its own internal httpx.AsyncClient so it is NOT tied to any
# shared client fixture or its event loop. The returned value is a plain str
# (loop-independent) that pytest-asyncio caches for the entire session.
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture(scope="session")
async def admin_token() -> str:
    """
    Get JWT access token for default admin account.
    Uses its own internal client — safe to call from the session event loop.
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
        if "mfa_required" in data:
            pytest.skip("Admin account has MFA enabled (test setup incomplete)")

        return data["access_token"]


@pytest.fixture(scope="session")
def admin_headers(admin_token: str) -> Dict[str, str]:
    """
    HTTP headers with admin Bearer token. Sync fixture — no event loop needed.
    """
    return {"Authorization": f"Bearer {admin_token}"}


@pytest_asyncio.fixture(scope="session")
async def viewer_token(admin_headers: Dict[str, str]) -> str:
    """
    Auto-register a viewer user and return its access token.
    Uses its own internal client — safe to call from the session event loop.
    """
    viewer_username = f"viewer_{uuid4().hex[:8]}"
    viewer_email = f"{viewer_username}@test.local"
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
        if "mfa_required" in data:
            pytest.skip("Viewer account has MFA enabled (test setup incomplete)")

        return data["access_token"]


@pytest.fixture(scope="session")
def viewer_headers(viewer_token: str) -> Dict[str, str]:
    """
    HTTP headers with viewer Bearer token. Sync fixture — no event loop needed.
    """
    return {"Authorization": f"Bearer {viewer_token}"}


# ---------------------------------------------------------------------------
# Function-scoped client fixture
# Fresh httpx.AsyncClient per test — runs in the SAME event loop as the test.
# No cross-loop I/O, no "Event loop is closed" errors.
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def client() -> AsyncGenerator[httpx.AsyncClient, None]:
    """
    Function-scoped async HTTP client.
    Each test gets a fresh client in its own event loop.
    """
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10) as ac:
        yield ac


# ---------------------------------------------------------------------------
# Peer fixtures (function-scoped, use the function-scoped client)
# ---------------------------------------------------------------------------

@pytest_asyncio.fixture
async def test_peer(
    client: httpx.AsyncClient, admin_headers: Dict[str, str]
) -> AsyncGenerator[Dict, None]:
    """
    Function-scoped fixture that creates a test peer.

    Yields:
        Peer response dict with: id, name, public_key, status, etc.

    Cleanup:
        Revokes the peer after test completes.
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

    # Cleanup: revoke the peer
    try:
        await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=admin_headers,
        )
    except Exception as e:
        print(f"Warning: Failed to revoke test peer {peer_id}: {e}")


@pytest_asyncio.fixture
async def another_test_peer(
    client: httpx.AsyncClient, admin_headers: Dict[str, str]
) -> AsyncGenerator[Dict, None]:
    """
    Additional test peer fixture for tests that need multiple peers.
    Same behavior as test_peer.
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

    try:
        await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=admin_headers,
        )
    except Exception:
        pass
