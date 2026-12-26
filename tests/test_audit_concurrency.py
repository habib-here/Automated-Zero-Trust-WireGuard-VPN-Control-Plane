"""
Audit log tests under real concurrent load, tampering and failure.

They send simultaneous requests to the running API and also open their own
connections to its PostgreSQL. A mocked or single-connection database would
hide the problem they guard against: two writers extending the same audit
record at once.
"""

import asyncio
import os
from collections import Counter
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from typing import Dict
from uuid import uuid4

import httpx
import pyotp
import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.pool import NullPool

from config.security_config import settings
from src.models.audit_log import AuditLog
from src.models.peer import Peer, PeerStatus
from src.models.user import User
from src.services import peer_service
from src.services.audit_service import (
    _serialize_entry,
    create_audit_log,
    verify_audit_chain,
)
from src.utils.crypto import compute_hmac
from tests.conftest import BASE_URL, wg_pubkey

pytestmark = pytest.mark.api

# The database the API uses, reached through the port that Docker publishes
DATABASE_URL = os.environ.get("TEST_DATABASE_URL") or settings.database_url.replace(
    "@postgres:", "@localhost:"
)


# --- Helpers ---

@pytest.fixture
async def db_sessions():
    """Session factory where every session has its own database connection."""
    engine = create_async_engine(DATABASE_URL, poolclass=NullPool)
    yield async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    await engine.dispose()


@pytest.fixture
async def db(db_sessions):
    """One database session. Whatever a test leaves uncommitted is rolled back."""
    async with db_sessions() as session:
        yield session


@pytest.fixture
async def busy_client():
    """Client that opens as many connections as the test needs."""
    limits = httpx.Limits(max_connections=None)
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=30, limits=limits) as c:
        yield c


async def create_peers(client: httpx.AsyncClient, headers: Dict[str, str], n: int):
    """Create n devices at the same moment. Returns the responses."""
    bodies = [
        {"name": f"audit-{uuid4().hex[:12]}", "public_key": wg_pubkey()}
        for _ in range(n)
    ]
    return await asyncio.gather(
        *(client.post("/api/v1/peers/", headers=headers, json=b) for b in bodies)
    )


async def post_expecting_500(path: str, **kwargs) -> httpx.Response:
    """The server closes the connection after an internal error, so use a new one."""
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=10) as c:
        r = await c.post(path, **kwargs)
    assert r.status_code == 500
    return r


async def login(client: httpx.AsyncClient, username: str, password="WrongPass@12345"):
    return await client.post(
        "/api/v1/auth/login", json={"username": username, "password": password}
    )


async def find_logs(client: httpx.AsyncClient, headers: Dict[str, str], action: str):
    r = await client.get(
        "/api/v1/audit/logs", headers=headers, params={"action": action, "limit": 200}
    )
    assert r.status_code == 200
    return r.json()


async def assert_chain_valid(client: httpx.AsyncClient, headers: Dict[str, str]):
    r = await client.get("/api/v1/audit/verify", headers=headers)
    assert r.status_code == 200
    assert r.json()["tampered_entries"] == []
    assert r.json()["valid"] is True


@asynccontextmanager
async def broken_audit_log(db: AsyncSession, action: str):
    """Make the database refuse audit entries for one action."""
    name = f"test_refuse_{uuid4().hex[:8]}"
    await db.execute(text(
        f"ALTER TABLE audit_logs ADD CONSTRAINT {name} "
        f"CHECK (action <> '{action}') NOT VALID"
    ))
    await db.commit()
    try:
        yield
    finally:
        await db.rollback()
        await db.execute(text(f"ALTER TABLE audit_logs DROP CONSTRAINT {name}"))
        await db.commit()


# --- Tests ---

class TestConcurrentAuditWrites:
    """Actions at the same moment are all recorded, in one unbroken chain."""

    async def test_every_created_device_has_its_record(self, busy_client, admin_headers):
        """12 devices created at once: 12 successes, 12 records, chain intact."""
        responses = await create_peers(busy_client, admin_headers, 12)
        assert [r.status_code for r in responses] == [201] * 12

        created = {r.json()["id"] for r in responses}
        logged = [
            log["context"]["peer_id"]
            for log in await find_logs(busy_client, admin_headers, "peer.created")
            if log["context"]["peer_id"] in created
        ]
        assert sorted(logged) == sorted(created)
        await assert_chain_valid(busy_client, admin_headers)

    async def test_every_failed_sign_in_has_its_record(self, busy_client, admin_headers):
        """60 failed sign-ins at once leave 60 records and an intact chain."""
        names = [f"nobody_{uuid4().hex[:12]}" for _ in range(60)]
        responses = await asyncio.gather(*(login(busy_client, n) for n in names))
        assert {r.status_code for r in responses} == {401}

        logs = await find_logs(busy_client, admin_headers, "auth.login_failed")
        logged = [
            log["context"]["username"]
            for log in logs
            if log["context"] and log["context"].get("username") in names
        ]
        assert sorted(logged) == sorted(names)
        await assert_chain_valid(busy_client, admin_headers)

    async def test_separate_processes_share_one_chain(
        self, busy_client, admin_headers, db_sessions
    ):
        """The API and this test process write at once, each on its own connections."""
        marker = f"test.{uuid4().hex[:12]}"

        async def write(i: int):
            async with db_sessions() as session:
                await create_audit_log(session, action=marker, description=f"entry {i}")
                await session.commit()

        responses = await asyncio.gather(
            *(write(i) for i in range(40)),
            *(login(busy_client, f"nobody_{uuid4().hex[:12]}") for _ in range(40)),
        )
        assert {r.status_code for r in responses[40:]} == {401}
        assert len(await find_logs(busy_client, admin_headers, marker)) == 40
        await assert_chain_valid(busy_client, admin_headers)

    async def test_wrong_passwords_at_once_all_count(self, busy_client, admin_headers):
        """Simultaneous wrong passwords count one by one and lock the account."""
        username = f"target_{uuid4().hex[:8]}"
        password = "TargetPass@12345"
        r = await busy_client.post(
            "/api/v1/auth/register",
            headers=admin_headers,
            json={
                "username": username,
                "email": f"{username}@example.com",
                "password": password,
                "role": "viewer",
            },
        )
        assert r.status_code == 201

        responses = await asyncio.gather(*(login(busy_client, username) for _ in range(5)))
        assert {r.status_code for r in responses} == {401}
        assert (await login(busy_client, username, password)).status_code == 403

        logs = await find_logs(busy_client, admin_headers, "auth.login_")
        mine = [log for log in logs if log["actor_username"] == username]
        assert sorted(
            log["context"]["failed_attempts"]
            for log in mine
            if log["action"] == "auth.login_failed"
        ) == [1, 2, 3, 4, 5]
        assert [log["action"] for log in mine].count("auth.login_locked") == 1
        await assert_chain_valid(busy_client, admin_headers)

    async def test_one_change_leaves_one_record(self, busy_client, test_peer, mfa_admin):
        """The same device revoked 6 times at once: one success, one record."""
        headers, secret = mfa_admin
        body = {"totp_code": pyotp.TOTP(secret).now()}
        url = f"/api/v1/peers/{test_peer['id']}/revoke"
        responses = await asyncio.gather(
            *(busy_client.post(url, headers=headers, json=body) for _ in range(6))
        )
        assert Counter(r.status_code for r in responses) == {200: 1, 400: 5}
        records = [
            log
            for log in await find_logs(busy_client, headers, "peer.revoked")
            if log["context"]["peer_id"] == test_peer["id"]
        ]
        assert len(records) == 1


class TestTamperDetection:
    """The integrity check still catches real tampering. Nothing here is committed."""

    @staticmethod
    async def add_entries(db: AsyncSession, n: int):
        # Play a superuser, who can switch the append-only trigger off
        await db.execute(text("SET LOCAL session_replication_role = replica"))
        return [
            await create_audit_log(db, action="test.tamper", description=f"entry {i}")
            for i in range(n)
        ]

    async def test_altered_entry_is_found(self, db):
        entries = await self.add_entries(db, 3)
        await db.execute(
            update(AuditLog)
            .where(AuditLog.id == entries[1].id)
            .values(description="nothing to see here")
        )
        db.expire_all()
        result = await verify_audit_chain(db)
        assert result["valid"] is False
        assert [(t["sequence_number"], t["reason"]) for t in result["tampered_entries"]] == [
            (entries[1].sequence_number, "invalid_hmac")
        ]

    async def test_deleted_entry_is_found(self, db):
        entries = await self.add_entries(db, 3)
        deleted, after = entries[1].sequence_number, entries[2].sequence_number
        await db.execute(delete(AuditLog).where(AuditLog.sequence_number == deleted))
        result = await verify_audit_chain(db)
        assert result["valid"] is False
        assert [(t["sequence_number"], t["reason"]) for t in result["tampered_entries"]] == [
            (after, "missing_entry")
        ]

    async def test_old_concurrency_gap_looks_different(self, db):
        """
        Before writers took turns, an entry could be linked to the one before
        its neighbour. That shows as broken_chain alone. Deleting the skipped
        entry must still be found.
        """
        first, skipped = await self.add_entries(db, 2)
        now = datetime.now(timezone.utc)
        fields = dict(
            sequence_number=skipped.sequence_number + 1,
            action="test.tamper",
            severity="info",
            description="written by the old code",
            actor_id=None,
            actor_username=None,
            actor_ip=None,
            context=None,
            previous_hash=first.entry_hash,
        )
        signature = compute_hmac(_serialize_entry(**fields, created_at=now.isoformat()))
        db.add(AuditLog(**fields, created_at=now, entry_hash=signature))
        await db.flush()

        async def problems():
            result = await verify_audit_chain(db)
            return [(t["sequence_number"], t["reason"]) for t in result["tampered_entries"]]

        number = fields["sequence_number"]
        assert await problems() == [(number, "broken_chain")]

        await db.delete(skipped)
        await db.flush()
        assert await problems() == [(number, "missing_entry")]


class TestFailedAuditWrite:
    """No record, no change: a failed audit write is never ignored."""

    async def test_device_is_not_created(self, client, admin_headers, db):
        key = wg_pubkey()
        async with broken_audit_log(db, "peer.created"):
            await post_expecting_500(
                "/api/v1/peers/",
                headers=admin_headers,
                json={"name": f"audit-{uuid4().hex[:12]}", "public_key": key},
            )
        found = await db.execute(select(Peer).where(Peer.public_key == key))
        assert found.scalar_one_or_none() is None
        await assert_chain_valid(client, admin_headers)

    async def test_device_is_not_suspended(self, client, admin_headers, test_peer, db):
        async with broken_audit_log(db, "peer.suspended"):
            await post_expecting_500(
                f"/api/v1/peers/{test_peer['id']}/suspend", headers=admin_headers
            )
        r = await client.get(f"/api/v1/peers/{test_peer['id']}", headers=admin_headers)
        assert r.json()["status"] == "active"

    async def test_failed_sign_in_reports_the_error(self, admin_headers, db):
        async with broken_audit_log(db, "auth.login_failed"):
            r = await post_expecting_500(
                "/api/v1/auth/login",
                json={"username": f"nobody_{uuid4().hex[:12]}", "password": "WrongPass@12345"},
            )
        assert "token" not in r.text

    async def test_wireguard_is_put_back(self, admin_headers, db, db_sessions, monkeypatch):
        """WireGuard changes first, so it must be undone when saving fails."""
        wg = {}

        async def add(public_key, allowed_ips, preshared_key=None):
            for other in [k for k, ip in wg.items() if ip == allowed_ips]:
                wg[other] = None  # WireGuard moves an address to the newest key
            wg[public_key] = allowed_ips

        async def remove(public_key):
            wg.pop(public_key, None)

        monkeypatch.setattr(peer_service, "add_peer_to_wg", add)
        monkeypatch.setattr(peer_service, "remove_peer_from_wg", remove)

        admin = (await db.execute(select(User).where(User.username == "admin"))).scalar_one()
        actor = dict(actor_username="admin", actor_ip="127.0.0.1")

        async def run(action, **kwargs):
            async with db_sessions() as session:
                return await action(session, **kwargs, **actor)

        async def create(key):
            return await run(
                peer_service.create_peer, name=f"audit-{uuid4().hex[:12]}",
                public_key=key, description=None, created_by=admin.id,
            )

        # A new device never stays in WireGuard without its record
        async with broken_audit_log(db, "peer.created"):
            with pytest.raises(Exception, match="test_refuse"):
                await create(wg_pubkey())
        assert wg == {}

        # A failed key change gives the address back to the old key
        old_key, new_key = wg_pubkey(), wg_pubkey()
        peer = await create(old_key)
        before = dict(wg)
        target = dict(peer_id=peer.id, actor_id=admin.id)
        async with broken_audit_log(db, "peer.key_rotation_initiated"):
            with pytest.raises(Exception, match="test_refuse"):
                await run(
                    peer_service.initiate_key_rotation, new_public_key=new_key, **target
                )
        assert wg == before

        # A device that couldn't be restored stays blocked
        await run(peer_service.suspend_peer, **target)
        async with broken_audit_log(db, "peer.restored"):
            with pytest.raises(Exception, match="test_refuse"):
                await run(peer_service.restore_peer, **target)
        assert wg == {}

        revoked = await run(peer_service.revoke_peer, **target)
        assert revoked.status == PeerStatus.REVOKED
