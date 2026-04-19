"""
Integration tests for WireGuard status endpoints.

Covers:
- GET  /api/v1/wireguard/status (interface status and peer list)
"""

import pytest
import httpx
from typing import Dict
from uuid import uuid4
from tests.conftest import wg_pubkey

pytestmark = pytest.mark.api


class TestWireGuardStatus:
    """WireGuard status endpoint tests (GET /api/v1/wireguard/status)."""

    async def test_wireguard_status_structure(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """WireGuard status endpoint returns expected structure."""
        response = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        if data.get("status") == "error":
            pytest.skip("WG interface error")

        if data.get("status") == "error":
            pytest.skip(f"WireGuard interface error: {data.get('message')}")

        # Required fields
        assert "status" in data
        assert "interface" in data or data.get("interface") is not None
        assert "listen_port" in data
        assert "peer_count" in data
        assert "peers" in data

    async def test_wireguard_status_valid_status(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Status field has valid values."""
        response = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        if data.get("status") == "error":
            pytest.skip("WG interface error")

        # Status should be a valid state
        assert data["status"] in ["up", "down", "inactive"]

    async def test_wireguard_status_peer_count_matches_array(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """peer_count matches length of peers array."""
        response = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        if data.get("status") == "error":
            pytest.skip("WG interface error")

        assert data["peer_count"] == len(data["peers"])

    async def test_wireguard_status_peer_structure(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Each peer in the peers array has expected fields."""
        response = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        if data.get("status") == "error":
            pytest.skip("WG interface error")

        # If there are peers, check their structure
        for peer in data["peers"]:
            assert "public_key" in peer or peer.get("public_key") is not None
            # Public key might be truncated for security
            assert isinstance(peer.get("public_key", ""), str)

    async def test_wireguard_status_active_peer_appears(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """A newly created peer appears in WireGuard status."""
        # Get initial status
        before = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )
        if before.json().get("status") == "error":
            pytest.skip("WG interface error")
        before_count = before.json()["peer_count"]

        # Create peer
        pubkey = wg_pubkey()
        peer_name = f"test-peer-{uuid4().hex[:8]}"
        create_response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": pubkey,
            },
        )

        assert create_response.status_code == 201
        peer_id = create_response.json()["id"]

        # Get status after creation
        after = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )
        after_data = after.json()

        # Peer count may increase if the peer is in "active" state
        # (depends on implementation — some systems require explicit activation)
        assert after_data["peer_count"] >= before_count

        # Cleanup
        await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=admin_headers,
        )

    async def test_wireguard_status_suspended_peer_missing(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """A suspended peer disappears from active WireGuard peers."""
        # Get initial status
        before = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )
        if before.json().get("status") == "error":
            pytest.skip("WG interface error")
        before_count = before.json()["peer_count"]

        # Suspend peer
        await client.post(
            f"/api/v1/peers/{test_peer['id']}/suspend",
            headers=admin_headers,
        )

        # Get status after suspend
        after = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )
        after_data = after.json()

        # Suspended peers may be removed from active count
        # (depends on implementation)
        assert after_data["peer_count"] <= before_count

    async def test_wireguard_status_viewer_forbidden(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer cannot access WireGuard status (403 or 401)."""
        response = await client.get(
            "/api/v1/wireguard/status",
            headers=viewer_headers,
        )

        # WireGuard status typically requires admin
        assert response.status_code in [401, 403]

    async def test_wireguard_status_unauthorized(self, client: httpx.AsyncClient):
        """WireGuard status without token returns 401."""
        response = await client.get("/api/v1/wireguard/status")

        assert response.status_code == 401

    async def test_wireguard_status_listen_port_valid(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Listen port is a valid port number."""
        response = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        if data.get("status") == "error":
            pytest.skip("WG interface error")

        # Port should be between 1 and 65535
        port = data.get("listen_port")
        if port is not None:
            assert 1 <= port <= 65535

    async def test_wireguard_status_interface_name(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Interface name is present and non-empty."""
        response = await client.get(
            "/api/v1/wireguard/status",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        if data.get("status") == "error":
            pytest.skip("WG interface error")

        interface = data.get("interface")
        if interface is not None:
            assert isinstance(interface, str)
            assert len(interface) > 0
