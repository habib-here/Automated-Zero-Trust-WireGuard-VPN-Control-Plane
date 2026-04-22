"""
Pytest fixtures for E2E UI tests using Playwright.

Provides:
- page: Playwright Page object (from pytest-playwright)
- logged_in_page: Page fixture already authenticated and at dashboard
- admin_api_token: JWT token for API authentication in tests
- generate_wg_pubkey(): Helper to generate real WireGuard public keys
- test_peer_id: Creates peer via API, yields peer ID, cleans up after test
"""

import os
import subprocess
import pytest
import httpx
from uuid import uuid4
from typing import AsyncGenerator

# Environment
BASE_URL = os.getenv("BASE_URL", "http://localhost:8000")
DEFAULT_ADMIN_USERNAME = os.getenv("ADMIN_USERNAME", "admin")
DEFAULT_ADMIN_PASSWORD = os.getenv("ADMIN_PASSWORD", "Admin@SecureVPN2026!")


def pytest_configure(config):
    """Register custom pytest markers."""
    config.addinivalue_line("markers", "e2e: E2E UI test using Playwright")


def generate_wg_pubkey() -> str:
    """
    Generate a real WireGuard public key using wg command-line tools.

    Returns:
        44-character base64 WireGuard public key

    Raises:
        RuntimeError: if wg tools not installed or command fails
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

        # Derive public key from private key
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
            "WireGuard tools not installed. Install via: apt-get install wireguard-tools"
        )
    except subprocess.CalledProcessError as e:
        raise RuntimeError(f"wg command failed: {e.stderr}")


@pytest.fixture(scope="session", autouse=True)
def check_server_running():
    """
    Check if the application server is running before tests.
    Skips all E2E tests if server not reachable.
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
        f"Server not running at {BASE_URL}. "
        "Start it with: docker-compose up -d"
    )


@pytest.fixture
async def admin_api_token() -> str:
    """
    Get JWT access token for admin account via API login.

    Used to set up test data (create peers, etc.) that UI tests interact with.

    Yields:
        Bearer token for authorization header
    """
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10) as client:
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": DEFAULT_ADMIN_USERNAME,
                "password": DEFAULT_ADMIN_PASSWORD,
            },
        )

        if response.status_code != 200:
            pytest.fail(f"Failed to login as admin via API: {response.text}")

        data = response.json()
        if "mfa_required" in data:
            pytest.skip("Admin account has MFA enabled (test setup incomplete)")

        return data["access_token"]


@pytest.fixture
async def test_peer_id(admin_api_token: str) -> AsyncGenerator[str, None]:
    """
    Create a test peer via API, yield its ID, revoke after test.

    This fixture allows UI tests to interact with a pre-existing peer.

    Yields:
        Peer ID string that can be used in UI test assertions
    """
    pubkey = generate_wg_pubkey()
    peer_name = f"e2e-test-peer-{uuid4().hex[:8]}"

    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10) as client:
        # Create peer
        response = await client.post(
            "/api/v1/peers/",
            headers={"Authorization": f"Bearer {admin_api_token}"},
            json={
                "name": peer_name,
                "public_key": pubkey,
                "description": "E2E test peer for UI tests",
            },
        )

        if response.status_code != 201:
            pytest.fail(f"Failed to create test peer: {response.text}")

        peer = response.json()
        peer_id = peer["id"]

        # Yield the peer ID to the test
        yield peer_id

        # Cleanup: Revoke the peer after test
        try:
            await client.post(
                f"/api/v1/peers/{peer_id}/revoke",
                headers={"Authorization": f"Bearer {admin_api_token}"},
            )
        except Exception as e:
            # Log but don't fail cleanup
            print(f"Warning: Failed to revoke test peer {peer_id}: {e}")


@pytest.fixture
async def logged_in_page(page):
    """
    Playwright Page fixture pre-authenticated and at dashboard.

    Navigates to BASE_URL, fills login form with admin credentials,
    clicks Sign In button, and waits for dashboard to load.

    Yields:
        Authenticated Playwright Page object ready for dashboard tests
    """
    # Navigate to login page
    await page.goto(f"{BASE_URL}/")
    await page.wait_for_load_state("networkidle")

    # Fill login form
    await page.fill("#login-username", DEFAULT_ADMIN_USERNAME)
    await page.fill("#login-password", DEFAULT_ADMIN_PASSWORD)

    # Click Sign In button
    await page.click("#login-btn")

    # Wait for dashboard to appear (login-screen hidden, dashboard-screen visible)
    await page.wait_for_selector("#dashboard-screen:not(.d-none)", timeout=5000)

    yield page
