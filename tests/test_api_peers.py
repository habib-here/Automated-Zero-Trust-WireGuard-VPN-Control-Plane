"""
Integration tests for peer management endpoints.

Covers:
- POST /api/v1/peers/ (create peer, validation)
- GET  /api/v1/peers/ (list, filter, pagination)
- GET  /api/v1/peers/{id} (get single peer)
- POST /api/v1/peers/{id}/suspend (suspend peer)
- POST /api/v1/peers/{id}/restore (restore peer)
- POST /api/v1/peers/{id}/revoke (revoke peer)
- GET  /api/v1/peers/ipam/stats (pool statistics)
"""

import pytest
import httpx
import pyotp
from uuid import uuid4
from typing import Dict, Tuple
from tests.conftest import wg_pubkey

pytestmark = pytest.mark.api


class TestCreatePeer:
    """Create peer endpoint tests (POST /api/v1/peers/)."""

    async def test_create_peer_valid(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Valid peer creation returns 201 with peer data."""
        pubkey = wg_pubkey()
        peer_name = f"test-peer-{uuid4().hex[:8]}"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": pubkey,
                "description": "Test peer",
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["name"] == peer_name
        assert data["public_key"] == pubkey
        assert data["status"] in ["pending_validation", "ip_assigned", "active"]
        assert "id" in data
        assert "assigned_ip" in data
        assert "created_at" in data

        # Cleanup — revoke requires live TOTP (2FA guard)
        mfa_headers, totp_secret = mfa_admin
        await client.post(
            f"/api/v1/peers/{data['id']}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )

    async def test_create_peer_same_name_allowed(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """Same peer name is allowed by the model (not unique)."""
        pubkey = wg_pubkey()

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": test_peer["name"],  # Same name
                "public_key": pubkey,
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["name"] == test_peer["name"]
        assert data["id"] != test_peer["id"]

    async def test_create_peer_duplicate_public_key(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """Duplicate public key returns 400."""
        peer_name = f"test-peer-{uuid4().hex[:8]}"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": test_peer["public_key"],  # Duplicate
            },
        )

        assert response.status_code == 400
        assert "public_key" in response.json()["detail"].lower() or "already" in response.json()["detail"].lower()

    async def test_create_peer_invalid_key_length(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Invalid public key length returns 422."""
        peer_name = f"test-peer-{uuid4().hex[:8]}"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": "TooShort",  # Must be 44 chars
            },
        )

        assert response.status_code == 422

    async def test_create_peer_invalid_key_chars(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Invalid public key characters returns 400 or 422."""
        peer_name = f"test-peer-{uuid4().hex[:8]}"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": "!" * 44,  # Invalid base64 chars
            },
        )

        # Should be rejected as invalid format
        assert response.status_code in [400, 422]

    async def test_create_peer_missing_name(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Missing name returns 422."""
        pubkey = wg_pubkey()

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "public_key": pubkey,
            },
        )

        assert response.status_code == 422

    async def test_create_peer_missing_public_key(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Missing public key returns 422."""
        peer_name = f"test-peer-{uuid4().hex[:8]}"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
            },
        )

        assert response.status_code == 422

    async def test_create_peer_viewer_forbidden(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer cannot create peers (returns 403 or 401)."""
        pubkey = wg_pubkey()
        peer_name = f"test-peer-{uuid4().hex[:8]}"

        response = await client.post(
            "/api/v1/peers/",
            headers=viewer_headers,
            json={
                "name": peer_name,
                "public_key": pubkey,
            },
        )

        assert response.status_code in [401, 403]

    async def test_create_peer_with_description(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Peer with description is created successfully."""
        pubkey = wg_pubkey()
        peer_name = f"test-peer-{uuid4().hex[:8]}"
        description = "A very detailed description of this peer"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": pubkey,
                "description": description,
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["description"] == description

        # Cleanup — revoke requires live TOTP (2FA guard)
        mfa_headers, totp_secret = mfa_admin
        await client.post(
            f"/api/v1/peers/{data['id']}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )


class TestListPeers:
    """List peers endpoint tests (GET /api/v1/peers/)."""

    async def test_list_peers_empty(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """List peers returns valid structure even if empty."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert "peers" in data
        assert "total" in data
        assert "limit" in data
        assert "offset" in data
        assert isinstance(data["peers"], list)

    async def test_list_peers_with_test_peer(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """List peers includes created peer."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        peer_ids = [p["id"] for p in data["peers"]]
        assert test_peer["id"] in peer_ids

    async def test_list_peers_pagination(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """List peers respects limit and offset."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
            params={"limit": 10, "offset": 0},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["limit"] == 10
        assert data["offset"] == 0

    async def test_list_peers_invalid_limit(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Invalid limit (> 100) returns 422."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
            params={"limit": 200},  # Max is 100
        )

        assert response.status_code == 422

    async def test_list_peers_filter_status(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """Filter by status returns matching peers."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
            params={"status_filter": "pending_validation"},
        )

        assert response.status_code == 200
        data = response.json()
        for peer in data["peers"]:
            assert peer["status"] == "pending_validation"

    async def test_list_peers_invalid_status_filter(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Invalid status filter returns 400."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
            params={"status_filter": "invalid_status"},
        )

        assert response.status_code == 400
        assert "Invalid status filter" in response.json()["detail"]

    async def test_list_peers_viewer_allowed(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer can list peers."""
        response = await client.get(
            "/api/v1/peers/",
            headers=viewer_headers,
        )

        assert response.status_code == 200


class TestGetPeer:
    """Get single peer endpoint tests (GET /api/v1/peers/{id})."""

    async def test_get_peer_valid(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """Get existing peer returns 200 with peer data."""
        response = await client.get(
            f"/api/v1/peers/{test_peer['id']}",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["id"] == test_peer["id"]
        assert data["name"] == test_peer["name"]

    async def test_get_peer_nonexistent(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Get non-existent peer returns 404."""
        fake_id = uuid4()
        response = await client.get(
            f"/api/v1/peers/{fake_id}",
            headers=admin_headers,
        )

        assert response.status_code == 404
        assert "Peer not found" in response.json()["detail"]

    async def test_get_peer_unauthorized(
        self, client: httpx.AsyncClient, test_peer: Dict
    ):
        """Get peer without token returns 401."""
        response = await client.get(f"/api/v1/peers/{test_peer['id']}")

        assert response.status_code == 401

    async def test_get_peer_viewer_allowed(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str], test_peer: Dict
    ):
        """Viewer can get peer details."""
        response = await client.get(
            f"/api/v1/peers/{test_peer['id']}",
            headers=viewer_headers,
        )

        assert response.status_code == 200


class TestPeerLifecycle:
    """Peer status transitions (suspend, restore, revoke)."""

    async def test_suspend_active_peer(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """Suspend an active peer changes status to suspended."""
        if test_peer["status"] != "active":
            pytest.skip("Peer not in 'active' state (WireGuard sync may have failed)")

        peer_id = test_peer["id"]

        response = await client.post(
            f"/api/v1/peers/{peer_id}/suspend",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "suspended"

    async def test_restore_suspended_peer(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """Restore a suspended peer returns to active."""
        if test_peer["status"] != "active":
            pytest.skip("Peer not in 'active' state")

        peer_id = test_peer["id"]

        # Suspend first
        await client.post(
            f"/api/v1/peers/{peer_id}/suspend",
            headers=admin_headers,
        )

        # Restore
        response = await client.post(
            f"/api/v1/peers/{peer_id}/restore",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        # Status after restore may be "active" or back to previous state
        assert data["status"] != "suspended"

    async def test_revoke_active_peer(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        test_peer: Dict,
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Revoke an active peer changes status to revoked.

        Revoke enforces the 2FA guard (peer statechart §5) — the caller must
        supply a valid live TOTP code. mfa_admin provides that capability.
        """
        if test_peer["status"] != "active":
            pytest.skip("Peer not in 'active' state")

        peer_id = test_peer["id"]
        mfa_headers, totp_secret = mfa_admin

        response = await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "revoked"
        assert data["revoked_at"] is not None

    async def test_revoke_requires_totp(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        test_peer: Dict,
    ):
        """Revoke without TOTP (admin has no MFA) returns 403.

        Verifies that the 2FA guard is actually enforced server-side.
        The default admin has no MFA enrolled → server blocks the revoke.
        """
        peer_id = test_peer["id"]

        # No totp_code in body — the default admin has no MFA → 403
        response = await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=admin_headers,
            json={"totp_code": "000000"},  # admin has no MFA → 403 before TOTP check
        )

        assert response.status_code == 403
        assert "MFA must be enabled" in response.json()["detail"]

    async def test_revoke_invalid_totp_rejected(
        self,
        client: httpx.AsyncClient,
        test_peer: Dict,
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Wrong TOTP code on revoke returns 401.

        MFA is enabled but code is deliberately wrong — server rejects it.
        """
        peer_id = test_peer["id"]
        mfa_headers, _ = mfa_admin

        response = await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=mfa_headers,
            json={"totp_code": "000000"},  # wrong code
        )

        assert response.status_code == 401
        assert "Invalid TOTP" in response.json()["detail"]

    async def test_revoke_suspended_peer(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        test_peer: Dict,
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Revoke a suspended peer."""
        if test_peer["status"] != "active":
            pytest.skip("Peer not in 'active' state")

        peer_id = test_peer["id"]
        mfa_headers, totp_secret = mfa_admin

        # Suspend first
        await client.post(
            f"/api/v1/peers/{peer_id}/suspend",
            headers=admin_headers,
        )

        # Then revoke with 2FA guard
        response = await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )

        assert response.status_code == 200
        data = response.json()
        assert data["status"] == "revoked"

    async def test_restore_revoked_peer_invalid(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        test_peer: Dict,
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Cannot restore a revoked peer (returns 400)."""
        peer_id = test_peer["id"]
        mfa_headers, totp_secret = mfa_admin

        # Revoke with 2FA guard
        await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )

        # Try to restore — should fail (revoked is a terminal state)
        response = await client.post(
            f"/api/v1/peers/{peer_id}/restore",
            headers=admin_headers,
        )

        assert response.status_code == 400

    async def test_suspend_already_suspended_invalid(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """Cannot suspend an already suspended peer (returns 400)."""
        peer_id = test_peer["id"]

        # Suspend first
        await client.post(
            f"/api/v1/peers/{peer_id}/suspend",
            headers=admin_headers,
        )

        # Try to suspend again
        response = await client.post(
            f"/api/v1/peers/{peer_id}/suspend",
            headers=admin_headers,
        )

        assert response.status_code == 400

    async def test_peer_action_viewer_forbidden(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str], test_peer: Dict
    ):
        """Viewer cannot suspend/revoke peers (403 or 401)."""
        peer_id = test_peer["id"]

        response = await client.post(
            f"/api/v1/peers/{peer_id}/suspend",
            headers=viewer_headers,
        )

        assert response.status_code in [401, 403]


class TestIPAM:
    """IP pool management tests."""

    async def test_ipam_stats(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Get IP pool statistics returns valid data."""
        response = await client.get(
            "/api/v1/peers/ipam/stats",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert "total" in data
        assert "allocated" in data
        assert "available" in data
        assert "subnet" in data
        assert data["total"] > 0
        assert data["allocated"] >= 0
        assert data["available"] >= 0
        assert data["available"] + data["allocated"] == data["total"]

    async def test_ipam_ip_allocated_on_create(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Creating a peer allocates an IP."""
        # Get stats before
        before = await client.get(
            "/api/v1/peers/ipam/stats",
            headers=admin_headers,
        )
        before_data = before.json()

        # Create peer
        pubkey = wg_pubkey()
        peer_name = f"test-peer-{uuid4().hex[:8]}"
        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": pubkey,
            },
        )

        peer_id = response.json()["id"]

        # Get stats after
        after = await client.get(
            "/api/v1/peers/ipam/stats",
            headers=admin_headers,
        )
        after_data = after.json()

        # Allocated should increase by 1
        assert after_data["allocated"] == before_data["allocated"] + 1

        # Cleanup — revoke requires live TOTP from MFA-enrolled admin (2FA guard)
        mfa_headers, totp_secret = mfa_admin
        await client.post(
            f"/api/v1/peers/{peer_id}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )

    async def test_ipam_ip_released_on_revoke(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        test_peer: Dict,
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Revoking a peer releases its IP."""
        if test_peer["status"] != "active":
            pytest.skip("Peer not in 'active' state")

        # Get stats before revoke
        before = await client.get(
            "/api/v1/peers/ipam/stats",
            headers=admin_headers,
        )
        before_data = before.json()
        before_available = before_data["available"]

        # Revoke — requires live TOTP from MFA-enrolled admin (2FA guard)
        mfa_headers, totp_secret = mfa_admin
        await client.post(
            f"/api/v1/peers/{test_peer['id']}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )

        # Get stats after revoke
        after = await client.get(
            "/api/v1/peers/ipam/stats",
            headers=admin_headers,
        )
        after_data = after.json()

        # Available should increase (IP released)
        assert after_data["available"] > before_available

    async def test_ipam_ip_reserved_on_suspend(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str], test_peer: Dict
    ):
        """Suspending a peer keeps its IP reserved."""
        # Get stats before suspend
        before = await client.get(
            "/api/v1/peers/ipam/stats",
            headers=admin_headers,
        )
        before_data = before.json()
        before_available = before_data["available"]

        # Suspend the peer
        await client.post(
            f"/api/v1/peers/{test_peer['id']}/suspend",
            headers=admin_headers,
        )

        # Get stats after suspend
        after = await client.get(
            "/api/v1/peers/ipam/stats",
            headers=admin_headers,
        )
        after_data = after.json()

        # Available IPs should not increase — suspended peer keeps its IP reserved
        assert after_data["available"] <= before_available