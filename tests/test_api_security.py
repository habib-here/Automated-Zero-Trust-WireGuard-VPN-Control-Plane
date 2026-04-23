"""
Integration tests for API security features.

Covers:
- Security headers (X-Content-Type-Options, X-Frame-Options, etc.)
- Input validation (XSS, SQL injection, oversized inputs)
- RBAC enforcement
- Unauthorized access (401/403)
- JWT attacks (alg:none)
"""

import pytest
import pyotp
import httpx
from uuid import uuid4
from typing import Dict, Tuple
from tests.conftest import wg_pubkey

pytestmark = pytest.mark.api


class TestSecurityHeaders:
    """Security headers middleware tests."""

    async def test_security_header_x_content_type_options(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """X-Content-Type-Options header present and correct."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        assert "x-content-type-options" in response.headers
        assert response.headers["x-content-type-options"].lower() == "nosniff"

    async def test_security_header_x_frame_options(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """X-Frame-Options header present and correct."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        assert "x-frame-options" in response.headers
        assert response.headers["x-frame-options"].lower() == "deny"

    async def test_security_header_x_xss_protection(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """X-XSS-Protection header present."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        assert "x-xss-protection" in response.headers
        assert "1" in response.headers["x-xss-protection"]

    async def test_security_header_strict_transport_security(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Strict-Transport-Security header present."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        assert "strict-transport-security" in response.headers

    async def test_security_header_content_security_policy(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Content-Security-Policy header present."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        assert "content-security-policy" in response.headers

    async def test_security_header_cache_control(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Cache-Control header present with no-store."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        assert "cache-control" in response.headers
        cache_control = response.headers["cache-control"].lower()
        assert "no-store" in cache_control or "no-cache" in cache_control


class TestInputValidation:
    """Input validation and sanitization tests."""

    async def test_xss_in_peer_name(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """XSS payload in peer name is stored as literal text (not executed)."""
        pubkey = wg_pubkey()
        xss_payload = "test-peer-<img src=x onerror=alert('xss')>"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": xss_payload,
                "public_key": pubkey,
            },
        )

        # API should accept or reject the whole payload, not execute it
        # (Pydantic validates alphanumeric + spaces, hyphens, underscores)
        if response.status_code == 201:
            data = response.json()
            assert data["name"] == xss_payload
            # Cleanup — revoke requires live TOTP from MFA-enrolled admin (2FA guard)
            mfa_headers, totp_secret = mfa_admin
            await client.post(
                f"/api/v1/peers/{data['id']}/revoke",
                headers=mfa_headers,
                json={"totp_code": pyotp.TOTP(totp_secret).now()},
            )
        else:
            # If rejected, that's also correct (validation error)
            assert response.status_code in [400, 422]

    async def test_xss_in_peer_description(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """XSS payload in description is stored as literal text."""
        pubkey = wg_pubkey()
        peer_name = f"test-peer-{uuid4().hex[:8]}"
        xss_payload = "Description with <script>alert('xss')</script>"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": pubkey,
                "description": xss_payload,
            },
        )

        if response.status_code == 201:
            data = response.json()
            # XSS should be stored as-is, not executed
            assert data["description"] == xss_payload
            # Cleanup — revoke requires live TOTP from MFA-enrolled admin (2FA guard)
            mfa_headers, totp_secret = mfa_admin
            await client.post(
                f"/api/v1/peers/{data['id']}/revoke",
                headers=mfa_headers,
                json={"totp_code": pyotp.TOTP(totp_secret).now()},
            )
        else:
            assert response.status_code in [400, 422]

    async def test_sql_injection_in_username(
        self, client: httpx.AsyncClient
    ):
        """SQL injection in username is rejected — no SQL error or 500 returned."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin' OR '1'='1",
                "password": "Password@123",
            },
        )

        # Pydantic validation rejects the malformed username (422) OR the ORM
        # treats it as a literal non-existent username (401). Either is safe.
        assert response.status_code in [401, 422]

    async def test_sql_injection_in_peer_name(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """SQL injection in peer name is treated as literal."""
        pubkey = wg_pubkey()
        sql_payload = "test'; DROP TABLE peers; --"

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": sql_payload,
                "public_key": pubkey,
            },
        )

        # Should be rejected by validation or stored as-is
        if response.status_code == 201:
            # Verify next requests still work (DB not dropped)
            peers_response = await client.get(
                "/api/v1/peers/",
                headers=admin_headers,
            )
            assert peers_response.status_code == 200
            # Cleanup — revoke requires live TOTP from MFA-enrolled admin (2FA guard)
            mfa_headers, totp_secret = mfa_admin
            await client.post(
                f"/api/v1/peers/{response.json()['id']}/revoke",
                headers=mfa_headers,
                json={"totp_code": pyotp.TOTP(totp_secret).now()},
            )
        else:
            assert response.status_code in [400, 422]

    async def test_oversized_peer_name(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Oversized peer name (>128 chars) is rejected."""
        pubkey = wg_pubkey()
        oversized_name = "a" * 200

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": oversized_name,
                "public_key": pubkey,
            },
        )

        assert response.status_code == 422

    async def test_oversized_peer_description(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Oversized description (>500 chars) is rejected."""
        pubkey = wg_pubkey()
        peer_name = f"test-peer-{uuid4().hex[:8]}"
        oversized_desc = "x" * 1000

        response = await client.post(
            "/api/v1/peers/",
            headers=admin_headers,
            json={
                "name": peer_name,
                "public_key": pubkey,
                "description": oversized_desc,
            },
        )

        assert response.status_code == 422

    async def test_null_bytes_in_username(
        self, client: httpx.AsyncClient
    ):
        """Null bytes in username are handled safely."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin\x00extra",
                "password": "Password@123",
            },
        )

        # Should be rejected or treated as literal
        assert response.status_code in [400, 401, 422]


class TestRBAC:
    """Role-Based Access Control tests."""

    async def test_viewer_can_list_peers(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer role can list peers."""
        response = await client.get(
            "/api/v1/peers/",
            headers=viewer_headers,
        )

        assert response.status_code == 200

    async def test_viewer_can_get_peer(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str], test_peer: Dict
    ):
        """Viewer role can get peer details."""
        response = await client.get(
            f"/api/v1/peers/{test_peer['id']}",
            headers=viewer_headers,
        )

        assert response.status_code == 200

    async def test_viewer_cannot_create_peer(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer role cannot create peers."""
        pubkey = wg_pubkey()

        response = await client.post(
            "/api/v1/peers/",
            headers=viewer_headers,
            json={
                "name": f"test-{uuid4().hex[:8]}",
                "public_key": pubkey,
            },
        )

        assert response.status_code in [401, 403]

    async def test_viewer_cannot_revoke_peer(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str], test_peer: Dict
    ):
        """Viewer role cannot revoke peers.

        A body with totp_code is included so Pydantic doesn't short-circuit
        with 422 before the RBAC/MFA guard fires. The viewer token is the
        meaningful input — RBAC or MFA guard must still reject it with 403.
        """
        response = await client.post(
            f"/api/v1/peers/{test_peer['id']}/revoke",
            headers=viewer_headers,
            json={"totp_code": "000000"},  # dummy — RBAC/MFA rejects before TOTP check
        )

        assert response.status_code in [401, 403]

    async def test_viewer_cannot_suspend_peer(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str], test_peer: Dict
    ):
        """Viewer role cannot suspend peers."""
        response = await client.post(
            f"/api/v1/peers/{test_peer['id']}/suspend",
            headers=viewer_headers,
        )

        assert response.status_code in [401, 403]

    async def test_admin_can_create_peer(
        self,
        client: httpx.AsyncClient,
        admin_headers: Dict[str, str],
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Admin role can create peers."""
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

        assert response.status_code == 201
        # Cleanup — revoke requires live TOTP from MFA-enrolled admin (2FA guard)
        mfa_headers, totp_secret = mfa_admin
        await client.post(
            f"/api/v1/peers/{response.json()['id']}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )

    async def test_admin_can_revoke_peer(
        self,
        client: httpx.AsyncClient,
        test_peer: Dict,
        mfa_admin: Tuple[Dict[str, str], str],
    ):
        """Admin role with MFA can revoke peers (2FA guard enforced)."""
        if test_peer["status"] != "active":
            pytest.skip("Peer not in 'active' state")

        mfa_headers, totp_secret = mfa_admin
        response = await client.post(
            f"/api/v1/peers/{test_peer['id']}/revoke",
            headers=mfa_headers,
            json={"totp_code": pyotp.TOTP(totp_secret).now()},
        )

        assert response.status_code == 200

    async def test_viewer_cannot_verify_audit(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer cannot verify audit (computationally expensive)."""
        response = await client.get(
            "/api/v1/audit/verify",
            headers=viewer_headers,
        )

        assert response.status_code in [401, 403]

    async def test_admin_can_verify_audit(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Admin can verify audit chain."""
        response = await client.get(
            "/api/v1/audit/verify",
            headers=admin_headers,
        )

        assert response.status_code == 200


class TestUnauthorizedAccess:
    """Unauthorized access control tests."""

    async def test_missing_token_returns_401(self, client: httpx.AsyncClient):
        """Protected endpoint without token returns 401."""
        response = await client.get("/api/v1/peers/")

        assert response.status_code == 401

    async def test_invalid_token_returns_401(self, client: httpx.AsyncClient):
        """Protected endpoint with invalid token returns 401."""
        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": "Bearer invalid.token.here"},
        )

        assert response.status_code == 401

    async def test_expired_token_returns_401(self, client: httpx.AsyncClient):
        """Protected endpoint with expired token returns 401."""
        # Expired token (likely from test harness or manually crafted)
        expired_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIiwibmFtZSI6IkpvaG4gRG9lIiwiZXhwIjoxNjAwMDAwMDAwfQ.dozjgNryP4J3jVmNHl0w5N_XgL0n3I9PlFUP0THsR8U"

        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": f"Bearer {expired_token}"},
        )

        assert response.status_code == 401

    async def test_tampered_token_returns_401(self, client: httpx.AsyncClient):
        """Protected endpoint with tampered token returns 401."""
        # Valid token structure but tampered payload
        tampered_token = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ0YW1wZXJlZCJ9.tampered"

        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": f"Bearer {tampered_token}"},
        )

        assert response.status_code == 401


class TestJWTAttacks:
    """JWT-specific security tests."""

    async def test_alg_none_attack_rejected(self, client: httpx.AsyncClient):
        """JWT with alg:none is rejected."""
        # Craft alg:none token
        alg_none_token = (
            "eyJhbGciOiJub25lIn0."
            "eyJzdWIiOiJhZG1pbiJ9."
            ""
        )

        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": f"Bearer {alg_none_token}"},
        )

        assert response.status_code == 401

    async def test_alg_confusion_attack_rejected(self, client: httpx.AsyncClient):
        """JWT with mismatched algorithm is rejected."""
        # Token with RS256 header but HMAC signature
        confused_token = (
            "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9."
            "eyJzdWIiOiJhZG1pbiJ9."
            "invalid_rsa_signature"
        )

        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": f"Bearer {confused_token}"},
        )

        assert response.status_code == 401

    async def test_missing_exp_claim_rejected(self, client: httpx.AsyncClient):
        """JWT without exp (expiration) claim is rejected."""
        # Token with valid header + payload that has no 'exp' — invalid signature
        response = await client.get(
            "/api/v1/peers/",
            headers={
                "Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJhZG1pbiIsInR5cGUiOiJhY2Nlc3MifQ.invalid_sig",
            },
        )

        assert response.status_code == 401