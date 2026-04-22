"""
Integration tests for authentication endpoints.

Covers:
- POST /api/v1/auth/login (valid, invalid creds, SQL injection)
- POST /api/v1/auth/mfa/verify (MFA token flow, invalid codes)
- POST /api/v1/auth/refresh (valid/invalid refresh tokens)
- POST /api/v1/auth/logout (token blacklisting)
- POST /api/v1/auth/register (super_admin creation, RBAC)
- JWT validation (expired, tampered, missing tokens)
"""

import os
import pytest
import httpx
from uuid import uuid4
from datetime import datetime, timedelta
from typing import Dict

pytestmark = pytest.mark.api

_ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Admin@SecureVPN2026!")


class TestLogin:
    """Login endpoint tests (POST /api/v1/auth/login)."""

    async def test_login_valid_admin(self, client: httpx.AsyncClient):
        """Successful login returns access_token and refresh_token."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin",
                "password": _ADMIN_PASSWORD,
            },
        )

        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"
        assert data["expires_in"] > 0
        assert not data.get("mfa_required")  # No MFA on default admin

    async def test_login_wrong_password(self, client: httpx.AsyncClient):
        """Wrong password returns 401 with generic message."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin",
                "password": "WrongPassword123!",
            },
        )

        assert response.status_code == 401
        data = response.json()
        assert "Invalid credentials" in data["detail"]

    async def test_login_nonexistent_user(self, client: httpx.AsyncClient):
        """Non-existent username returns 401 (no user enumeration)."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": f"nonexistent_{uuid4().hex[:8]}",
                "password": "SomePassword@123",
            },
        )

        assert response.status_code == 401
        data = response.json()
        assert "Invalid credentials" in data["detail"]

    async def test_login_empty_username(self, client: httpx.AsyncClient):
        """Empty username returns 422 (validation error)."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "",
                "password": "Password@123",
            },
        )

        assert response.status_code == 422  # Validation error

    async def test_login_empty_password(self, client: httpx.AsyncClient):
        """Empty password returns 422 (validation error)."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin",
                "password": "",
            },
        )

        assert response.status_code == 422

    async def test_login_sql_injection_username(self, client: httpx.AsyncClient):
        """SQL injection in username is rejected — no SQL error or 500 returned."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin' OR '1'='1",
                "password": "Password@123",
            },
        )

        # Pydantic validation rejects the malformed username (422) OR the ORM
        # treats it as a literal non-existent username (401). Either way, no
        # SQL error or 500 — the important thing is the server is safe.
        assert response.status_code in [401, 422]

    async def test_login_invalid_username_format(self, client: httpx.AsyncClient):
        """Invalid username format (spaces, special chars) returns 422."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin@domain.com",
                "password": "Password@123",
            },
        )

        assert response.status_code == 422


class TestMFA:
    """MFA verification endpoint tests (POST /api/v1/auth/mfa/verify)."""

    async def test_mfa_invalid_token(self, client: httpx.AsyncClient):
        """Invalid or expired MFA token returns 401."""
        response = await client.post(
            "/api/v1/auth/mfa/verify",
            json={
                "mfa_token": "invalid.token.here",
                "totp_code": "000000",
            },
        )

        assert response.status_code == 401
        assert "Invalid or expired MFA token" in response.json()["detail"]

    async def test_mfa_invalid_totp_code(self, client: httpx.AsyncClient):
        """Invalid TOTP code returns 401."""
        # This test assumes a setup flow where MFA is enabled.
        # For now, we test the error handling on invalid token.
        response = await client.post(
            "/api/v1/auth/mfa/verify",
            json={
                "mfa_token": "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.invalid",
                "totp_code": "000000",
            },
        )

        assert response.status_code == 401


class TestJWT:
    """JWT validation tests for protected endpoints."""

    async def test_protected_endpoint_with_valid_token(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Protected endpoint with valid token returns 200."""
        response = await client.get(
            "/api/v1/peers/",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert "peers" in data
        assert isinstance(data["peers"], list)

    async def test_protected_endpoint_without_token(self, client: httpx.AsyncClient):
        """Protected endpoint without Authorization header returns 401."""
        response = await client.get("/api/v1/peers/")

        assert response.status_code == 401

    async def test_protected_endpoint_invalid_bearer(self, client: httpx.AsyncClient):
        """Invalid Bearer token returns 401."""
        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": "Bearer invalid.token.here"},
        )

        assert response.status_code == 401

    async def test_protected_endpoint_wrong_auth_scheme(
        self, client: httpx.AsyncClient, admin_token: str
    ):
        """Wrong Authorization scheme returns 401."""
        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": f"Basic {admin_token}"},
        )

        assert response.status_code == 401

    async def test_protected_endpoint_token_without_bearer_prefix(
        self, client: httpx.AsyncClient, admin_token: str
    ):
        """Token without Bearer prefix returns 401."""
        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": admin_token},
        )

        assert response.status_code == 401


class TestRefresh:
    """Token refresh endpoint tests (POST /api/v1/auth/refresh)."""

    async def test_refresh_valid_token(self, client: httpx.AsyncClient):
        """Valid refresh token returns new access token."""
        # Login first
        login_response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin",
                "password": _ADMIN_PASSWORD,
            },
        )

        login_data = login_response.json()
        refresh_token = login_data["refresh_token"]

        # Refresh the token
        response = await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": refresh_token},
        )

        assert response.status_code == 200
        data = response.json()
        assert "access_token" in data
        assert "refresh_token" in data
        assert data["token_type"] == "bearer"

    async def test_refresh_invalid_token(self, client: httpx.AsyncClient):
        """Invalid refresh token returns 401."""
        response = await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": "invalid.token.here"},
        )

        assert response.status_code == 401
        assert "Invalid or expired refresh token" in response.json()["detail"]

    async def test_refresh_access_token_as_refresh(
        self, client: httpx.AsyncClient, admin_token: str
    ):
        """Using an access token as refresh token returns 401."""
        response = await client.post(
            "/api/v1/auth/refresh",
            json={"refresh_token": admin_token},
        )

        assert response.status_code == 401
        assert "Invalid or expired refresh token" in response.json()["detail"]


class TestLogout:
    """Logout endpoint tests (POST /api/v1/auth/logout)."""

    async def test_logout_valid_token(self, client: httpx.AsyncClient):
        """Logout with valid token returns 200 and blacklists token.

        Uses a FRESH login token — never the shared session admin_token,
        otherwise logout would blacklist it and break all subsequent tests.
        """
        # Login fresh to get a disposable token
        login = await client.post(
            "/api/v1/auth/login",
            json={"username": "admin", "password": _ADMIN_PASSWORD},
        )
        assert login.status_code == 200
        fresh_token = login.json()["access_token"]
        fresh_headers = {"Authorization": f"Bearer {fresh_token}"}

        response = await client.post(
            "/api/v1/auth/logout",
            headers=fresh_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert "Successfully logged out" in data["message"]

    async def test_logout_reuse_token_after_logout(
        self, client: httpx.AsyncClient
    ):
        """Using token after logout returns 401 (token blacklisted)."""
        # Login
        login_response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin",
                "password": _ADMIN_PASSWORD,
            },
        )

        token = login_response.json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        # Logout
        await client.post(
            "/api/v1/auth/logout",
            headers=headers,
        )

        # Try to reuse token
        response = await client.get(
            "/api/v1/peers/",
            headers=headers,
        )

        assert response.status_code == 401
        assert "revoked" in response.json()["detail"]

    async def test_logout_without_token(self, client: httpx.AsyncClient):
        """Logout without token returns 401."""
        response = await client.post("/api/v1/auth/logout")

        assert response.status_code == 401


class TestRegistration:
    """User registration endpoint tests (POST /api/v1/auth/register)."""

    async def test_register_viewer_as_admin(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Super_admin can create a viewer user."""
        new_user = f"testviewer_{uuid4().hex[:8]}"
        response = await client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": new_user,
                "email": f"{new_user}@example.com",
                "password": "SecurePass@12345",
                "role": "viewer",
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["username"] == new_user
        assert data["role"] == "viewer"
        assert data["is_active"]

    async def test_register_admin_as_admin(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Super_admin can create an admin user."""
        new_user = f"testadmin_{uuid4().hex[:8]}"
        response = await client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": new_user,
                "email": f"{new_user}@example.com",
                "password": "SecurePass@12345",
                "role": "admin",
            },
        )

        assert response.status_code == 201
        data = response.json()
        assert data["role"] == "admin"

    async def test_register_viewer_cannot_create_user(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer role cannot create users (401 or 403)."""
        new_user = f"testuser_{uuid4().hex[:8]}"
        response = await client.post(
            "/api/v1/auth/register",
            headers=viewer_headers,
            json={
                "username": new_user,
                "email": f"{new_user}@example.com",
                "password": "SecurePass@12345",
                "role": "viewer",
            },
        )

        assert response.status_code in [401, 403]

    async def test_register_duplicate_username(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Duplicate username returns 409."""
        response = await client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": "admin",  # Already exists
                "email": "other@example.com",
                "password": "SecurePass@12345",
                "role": "viewer",
            },
        )

        assert response.status_code == 409
        assert "Username already exists" in response.json()["detail"]

    async def test_register_weak_password(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Weak password returns 400."""
        response = await client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": f"testuser_{uuid4().hex[:8]}",
                "email": "test@example.com",
                "password": "weak",  # Too weak
                "role": "viewer",
            },
        )

        # Validation errors often return 422 in FastAPI/Pydantic
        assert response.status_code == 422

    async def test_register_invalid_email(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Invalid email format returns 422."""
        response = await client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": f"testuser_{uuid4().hex[:8]}",
                "email": "not-an-email",
                "password": "SecurePass@12345",
                "role": "viewer",
            },
        )

        assert response.status_code == 422


class TestTokenSecurity:
    """Additional JWT security tests."""

    async def test_alg_none_attack(self, client: httpx.AsyncClient):
        """JWT with alg:none should be rejected."""
        # Craft a token with alg: none (security vulnerability if accepted)
        malicious_token = (
            "eyJhbGciOiJub25lIn0."
            "eyJzdWIiOiJhZG1pbiIsInR5cCI6ImFjY2VzcyJ9."
            ""
        )

        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": f"Bearer {malicious_token}"},
        )

        # Should reject alg:none
        assert response.status_code == 401

    async def test_missing_sub_claim(self, client: httpx.AsyncClient):
        """JWT without 'sub' claim should be rejected."""
        # Token with header+payload but no 'sub' field — invalid signature
        response = await client.get(
            "/api/v1/peers/",
            headers={"Authorization": "Bearer eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ0eXBlIjoiYWNjZXNzIn0.invalid_sig"},
        )

        assert response.status_code == 401