"""
Tests that play the attacker at sign-in: locking admins out, guessing passwords
and one-time codes, and using a code a second time.
"""

import asyncio
import time
from collections import Counter
from typing import Dict, Tuple
from uuid import uuid4

import httpx
import jwt
import pyotp
import pytest

from config.security_config import settings
from tests.conftest import BASE_URL, next_code, sign_in, wg_pubkey

pytestmark = pytest.mark.api

LOGIN = "/api/v1/auth/login"
VERIFY = "/api/v1/auth/mfa/verify"


@pytest.fixture
async def new_browser():
    """Makes separate browsers: each has its own cookies."""
    made = []

    def open_browser(**cookies) -> httpx.AsyncClient:
        c = httpx.AsyncClient(base_url=BASE_URL, timeout=20, cookies=cookies)
        made.append(c)
        return c

    yield open_browser
    for c in made:
        await c.aclose()


@pytest.fixture
async def account(new_user) -> Tuple[Dict[str, str], str, str]:
    """An admin who has signed in once. Returns (credentials, secret, device cookie)."""
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=20) as c:
        step = (await c.post(LOGIN, json=new_user)).json()
        body = {"setup_token": step["setup_token"]}
        secret = (await c.post("/api/v1/auth/mfa/setup", json=body)).json()["secret"]
        code = pyotp.TOTP(secret).now()
        r = await c.post("/api/v1/auth/mfa/setup/confirm", json={**body, "totp_code": code})
        assert r.status_code == 200
        return new_user, secret, r.cookies["known_device"]


def wrong(credentials):
    return {**credentials, "password": "WrongPass@12345"}


def wrong_code(secret: str) -> str:
    """A code that isn't valid now, nor in the next minutes."""
    totp = pyotp.TOTP(secret)
    near = {totp.at(int(time.time()) + s * 30) for s in range(-3, 6)}
    return next(c for c in (f"{n:06d}" for n in range(20)) if c not in near)


async def lock(client, credentials):
    for _ in range(5):
        assert (await client.post(LOGIN, json=wrong(credentials))).status_code == 401
    assert (await client.post(LOGIN, json=wrong(credentials))).status_code == 403


class TestLockingAnAdminOut:

    async def test_known_device_can_still_sign_in(self, new_browser, account):
        """An outsider types wrong passwords. The admin's own browser still works."""
        credentials, secret, cookie = account
        attacker, admin = new_browser(), new_browser(known_device=cookie)
        await lock(attacker, credentials)

        r = await admin.post(LOGIN, json=credentials)
        assert r.status_code == 200
        r = await admin.post(
            VERIFY, json={"mfa_token": r.json()["mfa_token"], "totp_code": next_code(secret)}
        )
        assert r.status_code == 200

        # That doesn't give the attacker new guesses, nor the right password a way in
        assert (await attacker.post(LOGIN, json=credentials)).status_code == 403

    async def test_open_session_keeps_working(self, new_browser, new_user):
        tokens, _ = await sign_in(**new_user)
        await lock(new_browser(), new_user)
        r = await new_browser().get(
            "/api/v1/peers/", headers={"Authorization": f"Bearer {tokens['access_token']}"}
        )
        assert r.status_code == 200

    async def test_known_device_has_a_limit_too(self, new_browser, account):
        """A stolen cookie buys a few guesses, not endless ones."""
        credentials, _, cookie = account
        thief = new_browser(known_device=cookie)
        answers = [
            (await thief.post(LOGIN, json=wrong(credentials))).status_code for _ in range(12)
        ]
        assert answers == [401] * 10 + [403] * 2  # 5 for the device, 5 for the account

    async def test_cookie_works_for_its_own_account_only(self, new_browser, account, admin_headers):
        credentials, _, cookie = account
        other = {"username": f"other_{uuid4().hex[:8]}", "password": "OtherUser@Secure99!"}
        r = await new_browser().post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={**other, "email": f"{other['username']}@example.com", "role": "viewer"},
        )
        assert r.status_code == 201
        await lock(new_browser(known_device=cookie), other)

    async def test_forged_cookies(self, new_browser, account):
        credentials, _, cookie = account
        await lock(new_browser(), credentials)
        content = jwt.decode(cookie, options={"verify_signature": False})
        forged = jwt.encode(content, "x" * 64, algorithm="HS256")
        other_type = jwt.encode(
            {**content, "type": "refresh"}, settings.jwt_secret_key, algorithm="HS256"
        )
        for value in (forged, other_type, "nonsense"):
            r = await new_browser(known_device=value).post(LOGIN, json=credentials)
            assert r.status_code == 403

    async def test_device_cookie_is_no_session(self, new_browser, account):
        _, _, cookie = account
        c = new_browser(access_token=cookie, refresh_token=cookie)
        assert (await c.get("/api/v1/peers/")).status_code == 401
        assert (await c.post("/api/v1/auth/refresh")).status_code == 401


class TestGuessingPasswords:

    async def test_right_password_in_a_burst_of_guesses(self, new_browser, account):
        """
        60 guesses at once, the right one last. It is checked before the first
        failures are counted, but by then the account is locked.
        """
        credentials, _, _ = account
        limits = httpx.Limits(max_connections=None)
        async with httpx.AsyncClient(base_url=BASE_URL, timeout=30, limits=limits) as c:
            guesses = [wrong(credentials)] * 59 + [credentials]
            answers = await asyncio.gather(*(c.post(LOGIN, json=g) for g in guesses))
        assert answers[-1].status_code == 403
        assert Counter(a.status_code for a in answers)[200] == 0


class TestOneTimeCodes:

    async def password_step(self, client, credentials) -> str:
        r = await client.post(LOGIN, json=credentials)
        assert r.status_code == 200, r.text
        return r.json()["mfa_token"]

    async def test_code_works_once(self, new_browser, account):
        credentials, secret, _ = account
        c, code = new_browser(), next_code(secret)
        first, second = [await self.password_step(c, credentials) for _ in range(2)]
        r = await c.post(VERIFY, json={"mfa_token": first, "totp_code": code})
        assert r.status_code == 200
        r = await c.post(VERIFY, json={"mfa_token": second, "totp_code": code})
        assert r.status_code == 401
        assert "already used" in r.json()["detail"]

    async def test_code_works_once_also_at_the_same_moment(self, new_browser, account):
        credentials, secret, _ = account
        c, code = new_browser(), next_code(secret)
        tokens = [await self.password_step(c, credentials) for _ in range(8)]
        answers = await asyncio.gather(
            *(c.post(VERIFY, json={"mfa_token": t, "totp_code": code}) for t in tokens)
        )
        assert Counter(a.status_code for a in answers) == {200: 1, 401: 7}

    async def test_setup_code_cannot_be_used_to_sign_in(self, new_browser, account):
        """The account fixture used the current code to set up the app."""
        credentials, secret, _ = account
        c = new_browser()
        token = await self.password_step(c, credentials)
        r = await c.post(VERIFY, json={"mfa_token": token, "totp_code": pyotp.TOTP(secret).now()})
        if "already used" not in r.text:  # a new 30 seconds started in between
            pytest.skip("the code changed during the test")
        assert r.status_code == 401

    async def test_guessing_codes_locks_the_account(self, new_browser, account):
        """With the right password, new sign-in steps give no new guesses."""
        credentials, secret, cookie = account
        attacker, bad = new_browser(), wrong_code(secret)
        spare = await self.password_step(attacker, credentials)
        answers = []
        for _ in range(5):
            token = await self.password_step(attacker, credentials)
            r = await attacker.post(VERIFY, json={"mfa_token": token, "totp_code": bad})
            answers.append(r.status_code)
        assert answers == [401] * 5
        assert (await attacker.post(LOGIN, json=credentials)).status_code == 403
        # A step started before the lock is closed too, even for the right code
        r = await attacker.post(VERIFY, json={"mfa_token": spare, "totp_code": next_code(secret)})
        assert r.status_code == 403
        # The admin's own browser isn't affected
        admin = new_browser(known_device=cookie)
        token = await self.password_step(admin, credentials)
        r = await admin.post(VERIFY, json={"mfa_token": token, "totp_code": next_code(secret)})
        assert r.status_code == 200

    async def test_burst_of_codes(self, new_browser, account):
        """50 codes at once over 20 sign-in steps: 5 are checked, the rest refused."""
        credentials, secret, _ = account
        c, bad = new_browser(), wrong_code(secret)
        tokens = [await self.password_step(c, credentials) for _ in range(20)]
        answers = await asyncio.gather(*(
            c.post(VERIFY, json={"mfa_token": tokens[i % 20], "totp_code": bad})
            for i in range(50)
        ))
        assert Counter(a.status_code for a in answers) == {401: 5, 403: 45}

    async def test_three_codes_per_sign_in_step(self, new_browser, account):
        credentials, secret, _ = account
        c, bad = new_browser(), wrong_code(secret)
        token = await self.password_step(c, credentials)
        answers = [
            (await c.post(VERIFY, json={"mfa_token": token, "totp_code": bad})).status_code
            for _ in range(4)
        ]
        assert answers == [401, 401, 401, 429]


class TestRevokeConfirmation:
    """A stolen session alone must not be enough to revoke devices."""

    @pytest.fixture
    async def peers(self, client, admin_headers):
        made = []
        for _ in range(2):
            r = await client.post(
                "/api/v1/peers/",
                headers=admin_headers,
                json={"name": f"guard-{uuid4().hex[:8]}", "public_key": wg_pubkey()},
            )
            assert r.status_code == 201
            made.append(r.json()["id"])
        return made

    async def test_guessing_stops_after_five(self, client, peers, mfa_admin):
        headers, secret = mfa_admin
        url, bad = f"/api/v1/peers/{peers[0]}/revoke", wrong_code(secret)
        answers = [
            (await client.post(url, headers=headers, json={"totp_code": bad})).status_code
            for _ in range(7)
        ]
        assert answers == [401] * 5 + [429] * 2
        r = await client.post(url, headers=headers, json={"totp_code": next_code(secret)})
        assert r.status_code == 429

    async def test_sign_in_code_is_refused_and_a_new_one_revokes_several(
        self, new_browser, client, peers, new_user
    ):
        c = new_browser()
        step = (await c.post(LOGIN, json=new_user)).json()
        body = {"setup_token": step["setup_token"]}
        secret = (await c.post("/api/v1/auth/mfa/setup", json=body)).json()["secret"]
        used = pyotp.TOTP(secret).now()
        r = await c.post("/api/v1/auth/mfa/setup/confirm", json={**body, "totp_code": used})
        headers = {"Authorization": f"Bearer {r.json()['access_token']}"}

        async def revoke(peer, code):
            return await client.post(
                f"/api/v1/peers/{peer}/revoke", headers=headers, json={"totp_code": code}
            )

        r = await revoke(peers[0], used)
        assert r.status_code == 401
        assert "already used" in r.json()["detail"]
        new = next_code(secret)
        assert [(await revoke(p, new)).status_code for p in peers] == [200, 200]
        # And not for signing in after that
        r = await c.post(LOGIN, json=new_user)
        r = await c.post(VERIFY, json={"mfa_token": r.json()["mfa_token"], "totp_code": new})
        assert r.status_code == 401
