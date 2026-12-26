"""
Integration tests for authentication endpoints.

Covers:
- POST /api/v1/auth/login (valid, invalid creds, SQL injection)
- POST /api/v1/auth/mfa/setup and /mfa/setup/confirm (required first-time setup)
- POST /api/v1/auth/mfa/verify (MFA token flow, invalid codes)
- POST /api/v1/auth/refresh (valid/invalid refresh tokens)
- POST /api/v1/auth/logout (token blacklisting)
- POST /api/v1/auth/register (super_admin creation, RBAC)
- JWT validation (expired, tampered, missing tokens)
"""

import os
import time
import pytest
import pytest_asyncio
import httpx
import pyotp
from uuid import uuid4
from datetime import datetime, timedelta
from typing import Dict, Tuple

from tests.conftest import sign_in, wg_pubkey

pytestmark = pytest.mark.api

_ADMIN_PASSWORD = os.environ.get("ADMIN_PASSWORD", "Admin@SecureVPN2026!")


class TestLogin:
    """Login endpoint tests (POST /api/v1/auth/login)."""

    async def test_login_valid_admin(
        self, client: httpx.AsyncClient, admin_totp_secret: str
    ):
        """The default admin gets no session from the password alone."""
        response = await client.post(
            "/api/v1/auth/login",
            json={
                "username": "admin",
                "password": _ADMIN_PASSWORD,
            },
        )

        assert response.status_code == 200
        data = response.json()
        assert data["mfa_required"] is True
        assert "access_token" not in data
        assert not response.cookies

        # Password and one-time code together return the tokens
        tokens, _ = await sign_in("admin", _ADMIN_PASSWORD, admin_totp_secret)
        assert tokens["access_token"]
        assert tokens["refresh_token"]
        assert tokens["token_type"] == "bearer"
        assert tokens["expires_in"] > 0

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


async def assert_all_routes_refuse(client: httpx.AsyncClient, headers: Dict[str, str]):
    """Every protected route answers 401 with the client's cookies and these headers."""
    requests = [
        ("GET", "/api/v1/peers/", None),
        ("GET", "/api/v1/peers/ipam/stats", None),
        (
            "POST",
            "/api/v1/peers/",
            {"name": f"pending-{uuid4().hex[:8]}", "public_key": wg_pubkey()},
        ),
        ("GET", "/api/v1/auth/users", None),
        ("POST", "/api/v1/auth/logout", None),
        ("GET", "/api/v1/audit/logs", None),
        ("GET", "/api/v1/audit/verify", None),
        ("GET", "/api/v1/wireguard/status", None),
    ]
    statuses = {}
    for method, path, body in requests:
        response = await client.request(method, path, headers=headers, json=body)
        statuses[f"{method} {path}"] = response.status_code
    assert statuses == {route: 401 for route in statuses}


class TestRequiredMFASetup:
    """Accounts without MFA can sign in only far enough to set it up."""

    @pytest_asyncio.fixture
    async def new_user(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ) -> Dict[str, str]:
        """
        A super_admin with no MFA, as every existing account without it looks.
        super_admin passes every role check, so only the token can be refused.
        """
        username = f"setup_{uuid4().hex[:8]}"
        credentials = {"username": username, "password": "SetupUser@Secure99!"}
        response = await client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                **credentials,
                "email": f"{username}@example.com",
                "role": "super_admin",
            },
        )
        assert response.status_code == 201, response.text
        assert response.json()["mfa_enabled"] is False
        return credentials

    async def _password_step(self, client: httpx.AsyncClient, credentials) -> str:
        """Password step for a user without MFA. Returns the setup token."""
        response = await client.post("/api/v1/auth/login", json=credentials)
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["mfa_setup_required"] is True
        assert "access_token" not in data
        assert "refresh_token" not in data
        assert not response.cookies
        return data["setup_token"]

    @pytest.mark.parametrize("transport", ["bearer", "cookie"])
    async def test_refused_before_setup(
        self, client: httpx.AsyncClient, new_user: Dict[str, str], transport: str
    ):
        """The setup token opens no protected route, before or after the QR code."""
        setup_token = await self._password_step(client, new_user)
        response = await client.post(
            "/api/v1/auth/mfa/setup", json={"setup_token": setup_token}
        )
        assert response.status_code == 200, response.text

        headers = {}
        if transport == "bearer":
            headers["Authorization"] = f"Bearer {setup_token}"
        else:
            client.cookies.set("access_token", setup_token)
        await assert_all_routes_refuse(client, headers)

        response = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": setup_token}
        )
        assert response.status_code == 401
        response = await client.post(
            "/api/v1/auth/mfa/verify",
            json={"mfa_token": setup_token, "totp_code": "000000"},
        )
        assert response.status_code == 401

    async def test_works_after_setup(
        self, client: httpx.AsyncClient, new_user: Dict[str, str]
    ):
        """A correct first code signs the user in, and later logins ask for a code."""
        tokens, totp_secret = await sign_in(**new_user)
        headers = {"Authorization": f"Bearer {tokens['access_token']}"}
        response = await client.get("/api/v1/auth/users", headers=headers)
        assert response.status_code == 200
        user = next(
            u for u in response.json() if u["username"] == new_user["username"]
        )
        assert user["mfa_enabled"] is True

        response = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
        )
        assert response.status_code == 200
        client.cookies.clear()

        response = await client.post("/api/v1/auth/login", json=new_user)
        assert response.json()["mfa_required"] is True
        again, _ = await sign_in(**new_user, totp_secret=totp_secret)
        assert again["access_token"]

    async def test_wrong_first_code_leaves_mfa_off(
        self, client: httpx.AsyncClient, new_user: Dict[str, str]
    ):
        """A wrong first code gives no session and doesn't lock the user out."""
        setup_token = await self._password_step(client, new_user)
        await client.post("/api/v1/auth/mfa/setup", json={"setup_token": setup_token})
        # A code from another secret, as after a scan that went wrong
        for _ in range(4):
            response = await client.post(
                "/api/v1/auth/mfa/setup/confirm",
                json={
                    "setup_token": setup_token,
                    "totp_code": pyotp.TOTP(pyotp.random_base32()).now(),
                },
            )
            assert response.status_code == 401
            assert not response.cookies

        # The user can start again with a new QR code
        await self._password_step(client, new_user)
        tokens, _ = await sign_in(**new_user)
        assert tokens["access_token"]

    async def test_confirm_needs_setup_first(
        self, client: httpx.AsyncClient, new_user: Dict[str, str]
    ):
        """No code is accepted before a secret exists."""
        setup_token = await self._password_step(client, new_user)
        response = await client.post(
            "/api/v1/auth/mfa/setup/confirm",
            json={"setup_token": setup_token, "totp_code": "000000"},
        )
        assert response.status_code == 401

    async def test_setup_token_is_useless_after_setup(
        self, client: httpx.AsyncClient, new_user: Dict[str, str]
    ):
        """An old setup token can't replace the secret of a finished setup."""
        setup_token = await self._password_step(client, new_user)
        await sign_in(**new_user)

        response = await client.post(
            "/api/v1/auth/mfa/setup", json={"setup_token": setup_token}
        )
        assert response.status_code == 400
        assert "already enabled" in response.json()["detail"]

    async def test_other_tokens_cannot_start_setup(
        self, client: httpx.AsyncClient, admin_token: str
    ):
        """Only the setup token from login opens the setup routes."""
        for token in (admin_token, "invalid.token.here"):
            response = await client.post(
                "/api/v1/auth/mfa/setup", json={"setup_token": token}
            )
            assert response.status_code == 401


class TestMFAPendingToken:
    """The token issued after the password step may only be used at /mfa/verify."""

    @pytest_asyncio.fixture
    async def mfa_login(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ) -> Tuple[str, str]:
        """
        Password step for a super_admin with MFA enabled.
        super_admin passes every role check, so only the token itself can be refused.
        Returns: (mfa_token, totp_secret)
        """
        username = f"mfa_step_{uuid4().hex[:8]}"
        credentials = {"username": username, "password": "MfaStep@Secure99!"}

        response = await client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                **credentials,
                "email": f"{username}@example.com",
                "role": "super_admin",
            },
        )
        assert response.status_code == 201, response.text

        _, totp_secret = await sign_in(**credentials)

        response = await client.post("/api/v1/auth/login", json=credentials)
        assert response.status_code == 200, response.text
        data = response.json()
        assert data["mfa_required"] is True
        assert "access_token" not in data
        assert not response.cookies

        return data["mfa_token"], totp_secret

    @pytest.mark.parametrize("transport", ["bearer", "cookie"])
    async def test_pending_token_rejected_by_protected_routes(
        self, client: httpx.AsyncClient, mfa_login: Tuple[str, str], transport: str
    ):
        """Protected routes answer 401 until the TOTP step is complete."""
        mfa_token, _ = mfa_login
        headers = {}
        if transport == "bearer":
            headers["Authorization"] = f"Bearer {mfa_token}"
        else:
            client.cookies.set("access_token", mfa_token)

        await assert_all_routes_refuse(client, headers)

    async def test_pending_token_rejected_by_refresh(
        self, client: httpx.AsyncClient, mfa_login: Tuple[str, str]
    ):
        """The pending token cannot be exchanged for a session at /refresh."""
        mfa_token, _ = mfa_login
        response = await client.post(
            "/api/v1/auth/refresh", json={"refresh_token": mfa_token}
        )

        assert response.status_code == 401

    async def test_totp_step_completes_login(
        self, client: httpx.AsyncClient, mfa_login: Tuple[str, str]
    ):
        """A wrong code is refused; the right one returns a working access token."""
        mfa_token, totp_secret = mfa_login
        totp = pyotp.TOTP(totp_secret)
        # valid_window=1 accepts the neighbouring steps, so avoid those codes too
        now = int(time.time())
        accepted = {totp.at(now + step * 30) for step in range(-2, 3)}
        wrong_code = next(
            code for code in (f"{n:06d}" for n in range(10)) if code not in accepted
        )

        response = await client.post(
            "/api/v1/auth/mfa/verify",
            json={"mfa_token": mfa_token, "totp_code": wrong_code},
        )
        assert response.status_code == 401

        response = await client.post(
            "/api/v1/auth/mfa/verify",
            json={"mfa_token": mfa_token, "totp_code": totp.now()},
        )
        assert response.status_code == 200, response.text
        access_token = response.json()["access_token"]

        client.cookies.clear()
        response = await client.get(
            "/api/v1/peers/", headers={"Authorization": f"Bearer {access_token}"}
        )
        assert response.status_code == 200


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

    async def test_refresh_valid_token(
        self, client: httpx.AsyncClient, admin_totp_secret: str
    ):
        """Valid refresh token returns new access token."""
        # Login first
        tokens, _ = await sign_in("admin", _ADMIN_PASSWORD, admin_totp_secret)
        refresh_token = tokens["refresh_token"]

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

    async def test_logout_valid_token(
        self, client: httpx.AsyncClient, admin_totp_secret: str
    ):
        """Logout with valid token returns 200 and blacklists token.

        Uses a FRESH login token — never the shared session admin_token,
        otherwise logout would blacklist it and break all subsequent tests.
        """
        # Login fresh to get a disposable token
        tokens, _ = await sign_in("admin", _ADMIN_PASSWORD, admin_totp_secret)
        fresh_token = tokens["access_token"]
        fresh_headers = {"Authorization": f"Bearer {fresh_token}"}

        response = await client.post(
            "/api/v1/auth/logout",
            headers=fresh_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert "Successfully logged out" in data["message"]

    async def test_logout_reuse_token_after_logout(
        self, client: httpx.AsyncClient, admin_totp_secret: str
    ):
        """Using token after logout returns 401 (token blacklisted)."""
        # Login
        tokens, _ = await sign_in("admin", _ADMIN_PASSWORD, admin_totp_secret)
        token = tokens["access_token"]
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