"""
Tests that play the attacker against the audit log.

Each test gets its own empty PostgreSQL database, because most of them destroy
the log on purpose. The attacker here is a database superuser: triggers don't
stop them, so the changes must be found afterwards.
"""

import asyncio
import json
import os
import signal
import subprocess
import sys
from datetime import datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import httpx
import pytest
from sqlalchemy import delete, select, text, update
from sqlalchemy.engine import make_url
from sqlalchemy.exc import DBAPIError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine

from config.security_config import settings
from src.models.audit_log import AuditLog
from src.models.database import Base, protect_audit_log
from src.services import audit_checkpoint
from src.services.audit_checkpoint import (
    Checkpointer,
    make_checkpoint,
    public_key,
    read_checkpoints,
    signing_key,
)
from src.services.audit_service import (
    ChainScan,
    _serialize_entry,
    _signed_content,
    create_audit_log,
    export_line,
    scan_chain,
    verify_audit_chain,
)
from src.utils.crypto import compute_hmac
from tests.test_audit_concurrency import DATABASE_URL

pytestmark = pytest.mark.api

ROOT = Path(__file__).resolve().parent.parent
TOOL = ROOT / "tools" / "verify_audit_log.py"


# --- Helpers ---

class Lab:
    """A database with an audit log, its checkpoint file and an attacker."""

    def __init__(self, url, engine, path: Path):
        self.url, self.engine, self.path = url, engine, path
        self.sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
        self.checkpointer = Checkpointer(self.sessions, path)

    async def write(self, n: int = 1, action: str = "test.action"):
        for i in range(n):
            async with self.sessions() as db:
                await create_audit_log(db, action=action, description=f"entry {i}")
                await db.commit()

    async def checkpoint(self):
        return await self.checkpointer.run_once()

    async def attack(self, *statements):
        """Run statements as a superuser who switches the protection off."""
        async with self.sessions() as db:
            await db.execute(text("SET LOCAL session_replication_role = replica"))
            for s in statements:
                await db.execute(text(s) if isinstance(s, str) else s)
            await db.commit()

    async def verify(self):
        async with self.sessions() as db:
            return await verify_audit_chain(db, read_checkpoints(self.path))

    async def reasons(self):
        return [p["reason"] for p in (await self.verify())["tampered_entries"]]

    async def entries(self):
        async with self.sessions() as db:
            return (await db.scalars(select(AuditLog).order_by(AuditLog.sequence_number))).all()

    async def rewrite(self, key: str):
        """Change entry 2 and sign it and everything after it again with a key."""
        previous, changes = "GENESIS", []
        for e in await self.entries():
            if e.sequence_number == 2:
                e.description = "nothing to see here"
            e.previous_hash = previous
            previous = compute_hmac(_serialize_entry(**_signed_content(e)), key)
            changes.append(
                update(AuditLog).where(AuditLog.id == e.id).values(
                    description=e.description, previous_hash=e.previous_hash, entry_hash=previous
                )
            )
        await self.attack(*changes)

    async def export(self, path: Path) -> Path:
        path.write_bytes(b"".join(export_line(e) for e in await self.entries()))
        return path


@pytest.fixture
async def lab(tmp_path):
    name = f"audit_lab_{uuid4().hex[:12]}"
    server = create_async_engine(DATABASE_URL, isolation_level="AUTOCOMMIT")
    async with server.connect() as conn:
        await conn.execute(text(f"CREATE DATABASE {name}"))
    url = make_url(DATABASE_URL).set(database=name)
    engine = create_async_engine(url)
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)
        await protect_audit_log(conn)
    yield Lab(url, engine, tmp_path / "data" / "checkpoints.jsonl")
    await engine.dispose()
    async with server.connect() as conn:
        await conn.execute(text(f"DROP DATABASE {name} WITH (FORCE)"))
    await server.dispose()


def run_tool(log: Path, checkpoints: Path, *keys: str):
    options = [x for k in keys for x in ("--public-key", k)]
    # -I: no access to the project's code or settings
    return subprocess.run(
        [sys.executable, "-I", str(TOOL), str(log), str(checkpoints), *options],
        capture_output=True, text=True, timeout=20,
    )


def our_public_key() -> str:
    return public_key(signing_key(settings.audit_log_hmac_key))


# --- Someone with write access to the database ---

class TestDatabaseAttacker:

    async def test_untouched_log_is_valid(self, lab):
        await lab.write(5)
        assert await lab.checkpoint() == []
        await lab.write(3)
        assert await lab.checkpoint() == []
        assert (await lab.verify())["valid"] is True
        assert [c.size for c in read_checkpoints(lab.path)] == [6, 9]  # + "started" entry

    async def test_newest_entries_deleted(self, lab):
        await lab.write(10)
        await lab.checkpoint()
        await lab.attack("DELETE FROM audit_logs WHERE sequence_number > 7")
        assert await lab.reasons() == ["missing_newest"]
        # The running server notices by itself
        assert [p["reason"] for p in await lab.checkpoint()] == ["missing_newest"]

    async def test_everything_deleted(self, lab):
        await lab.write(10)
        await lab.checkpoint()
        await lab.attack("TRUNCATE audit_logs")
        assert await lab.reasons() == ["missing_newest"]
        assert [p["reason"] for p in await lab.checkpoint()] == ["missing_newest"]

    async def test_deleted_entries_replaced_by_new_ones(self, lab):
        """The count fits again and the new chain is valid, but it isn't the same log."""
        await lab.write(10)
        await lab.checkpoint()
        await lab.attack("DELETE FROM audit_logs WHERE sequence_number > 5")
        await lab.write(20)
        assert await lab.reasons() == ["checkpoint_mismatch"]
        assert [p["reason"] for p in await lab.checkpoint()] == ["checkpoint_mismatch"]

    async def test_old_copy_of_the_database_put_back(self, lab):
        await lab.write(5)
        await lab.checkpoint()
        await lab.attack("CREATE TABLE backup AS SELECT * FROM audit_logs")
        await lab.write(5)
        await lab.checkpoint()
        await lab.attack(
            "TRUNCATE audit_logs", "INSERT INTO audit_logs SELECT * FROM backup"
        )
        assert await lab.reasons() == ["missing_newest"]
        await lab.write(5)
        assert await lab.reasons() == ["checkpoint_mismatch"]

    async def test_edited_and_signed_again_without_the_key(self, lab):
        """Also before a checkpoint covers the entries."""
        await lab.write(4)
        await lab.rewrite("a key the attacker made up")
        async with lab.sessions() as db:
            result = await verify_audit_chain(db)
        assert {t["reason"] for t in result["tampered_entries"]} == {"invalid_hmac"}

    async def test_edited_and_signed_again_with_the_real_key(self, lab):
        """The key leaked, so the chain is perfect. The checkpoint still differs."""
        await lab.write(4)
        await lab.checkpoint()
        await lab.rewrite(settings.audit_log_hmac_key)
        assert await lab.reasons() == ["checkpoint_mismatch"]

    async def test_old_entry_edited_while_the_server_runs(self, lab):
        """Between two checkpoints only new entries are read, so the daily check finds it."""
        await lab.write(10)
        await lab.checkpoint()
        await lab.checkpoint()
        await lab.attack("UPDATE audit_logs SET description = 'x' WHERE sequence_number = 3")
        lab.checkpointer._scan_started -= audit_checkpoint.DAY + 1
        assert [p["reason"] for p in await lab.checkpoint()] == ["checkpoint_mismatch"]
        assert await lab.reasons() == ["invalid_hmac", "checkpoint_mismatch"]

    async def test_changed_log_is_never_signed(self, lab):
        await lab.write(10)
        await lab.checkpoint()
        before = lab.path.read_bytes()
        await lab.attack("DELETE FROM audit_logs WHERE sequence_number > 7")
        await lab.write(10)
        for _ in range(3):
            assert await lab.checkpoint()
        # Not after a restart either
        assert await Checkpointer(lab.sessions, lab.path).run_once()
        assert lab.path.read_bytes() == before

    @pytest.mark.parametrize("statement", [
        "UPDATE audit_logs SET description = 'x'",
        "DELETE FROM audit_logs",
        "TRUNCATE audit_logs",
    ])
    async def test_database_refuses_changes(self, lab, statement):
        """Without superuser tricks, PostgreSQL itself says no."""
        await lab.write(2)
        async with lab.sessions() as db:
            with pytest.raises(DBAPIError, match="append-only"):
                await db.execute(text(statement))
        assert len(await lab.entries()) == 2


    async def test_restricted_role_can_only_add(self, lab):
        """tools/restrict_database_role.sql: the app's own login can't switch it off."""
        role = f"wg_app_{uuid4().hex[:8]}"
        sql = (ROOT / "tools" / "restrict_database_role.sql").read_text()
        owner = create_async_engine(lab.url, isolation_level="AUTOCOMMIT")
        async with owner.connect() as conn:
            raw = (await conn.get_raw_connection()).driver_connection
            await raw.execute(sql.replace("wg_app", role))
            await conn.execute(text(f"ALTER ROLE {role} PASSWORD 'for-this-test'"))
        app = create_async_engine(lab.url.set(username=role, password="for-this-test"))
        try:
            async with AsyncSession(app) as db:
                await create_audit_log(db, action="test.action", description="allowed")
                await db.commit()
            for statement in (
                "UPDATE audit_logs SET description = 'x'",
                "DELETE FROM audit_logs",
                "TRUNCATE audit_logs",
                "ALTER TABLE audit_logs DISABLE TRIGGER audit_logs_append_only",
                "SET session_replication_role = replica",
                "DROP TABLE audit_logs",
            ):
                async with AsyncSession(app) as db:
                    with pytest.raises(DBAPIError, match="permission denied|must be owner"):
                        await db.execute(text(statement))
        finally:
            await app.dispose()
            async with owner.connect() as conn:
                await conn.execute(text(f"DROP OWNED BY {role}"))
                await conn.execute(text(f"DROP ROLE {role}"))
            await owner.dispose()


# --- Someone with full control of the server ---

class TestServerAttacker:

    async def test_copy_outside_the_server_shows_the_change(self, lab, tmp_path):
        """
        With the key and the checkpoint file, the attacker can make everything on
        the server fit. A checkpoint that already left it can't be changed.
        """
        await lab.write(10)
        await lab.checkpoint()
        copy = tmp_path / "copy.jsonl"
        copy.write_bytes(lab.path.read_bytes())

        await lab.rewrite(settings.audit_log_hmac_key)
        entries = await lab.entries()
        async with lab.sessions() as db:
            forged = await scan_chain(db, ChainScan())
        lab.path.write_bytes(make_checkpoint(forged.size, forged.digest.hexdigest()))
        assert (await lab.verify())["valid"] is True  # the known limit

        log = await lab.export(tmp_path / "log.jsonl")
        result = run_tool(log, copy, our_public_key())
        assert result.returncode == 1
        assert f"entries 1 to {entries[-1].sequence_number} are not what they were" in result.stdout

    async def test_checkpoint_file_deleted(self, lab):
        """Starting over is recorded in the log itself."""
        await lab.write(3)
        await lab.checkpoint()
        lab.path.unlink()
        await lab.checkpoint()
        started = [e for e in await lab.entries() if e.action == "audit.checkpoints_started"]
        assert [e.context["earlier_entries"] for e in started] == [3, 4]
        assert started[1].severity == "warning"

    async def test_checkpoint_file_changed(self, lab):
        await lab.write(3)
        await lab.checkpoint()
        line = json.loads(lab.path.read_bytes())
        lab.path.write_text(json.dumps({**line, "size": 2}) + "\n")
        with pytest.raises(ValueError):
            read_checkpoints(lab.path)
        with pytest.raises(ValueError):
            await lab.checkpoint()


class TestOfflineCheck:

    async def test_fits(self, lab, tmp_path):
        await lab.write(10)
        await lab.checkpoint()
        await lab.write(2)
        log = await lab.export(tmp_path / "log.jsonl")
        result = run_tool(log, lab.path, our_public_key())
        assert result.returncode == 0, result.stdout + result.stderr
        assert "OK: 13 entries" in result.stdout
        assert "newest 2 are not covered" in result.stdout

    async def test_newest_deleted(self, lab, tmp_path):
        await lab.write(10)
        await lab.checkpoint()
        log = await lab.export(tmp_path / "log.jsonl")
        log.write_bytes(b"".join(log.read_bytes().splitlines(keepends=True)[:-3]))
        result = run_tool(log, lab.path, our_public_key())
        assert result.returncode == 1
        assert "the newest entries are gone" in result.stdout

    async def test_unknown_key(self, lab, tmp_path):
        await lab.write(1)
        await lab.checkpoint()
        log = await lab.export(tmp_path / "log.jsonl")
        result = run_tool(log, lab.path, public_key(signing_key("someone else")))
        assert result.returncode == 1

    async def test_with_the_running_api(self, client, admin_headers, tmp_path):
        """Download both files from the API and check them with the tool."""
        exported = await client.get("/api/v1/audit/export", headers=admin_headers)
        assert exported.status_code == 200
        size = exported.content.count(b"\n")
        for _ in range(40):  # a checkpoint follows within seconds
            r = await client.get("/api/v1/audit/verify", headers=admin_headers)
            checkpoint = r.json()["checkpoint"]
            if checkpoint and checkpoint["size"] >= size:
                break
            await asyncio.sleep(0.5)
        assert r.json()["valid"] is True
        exported = await client.get("/api/v1/audit/export", headers=admin_headers)
        saved = await client.get("/api/v1/audit/checkpoints", headers=admin_headers)
        (tmp_path / "log.jsonl").write_bytes(exported.content)
        (tmp_path / "checkpoints.jsonl").write_bytes(saved.content)
        result = run_tool(
            tmp_path / "log.jsonl", tmp_path / "checkpoints.jsonl", checkpoint["public_key"]
        )
        assert result.returncode == 0, result.stdout + result.stderr

    @pytest.mark.parametrize("path", ["export", "checkpoints"])
    async def test_downloads_are_for_admins(self, client, viewer_headers, path):
        url = f"/api/v1/audit/{path}"
        assert (await client.get(url)).status_code == 401
        assert (await client.get(url, headers=viewer_headers)).status_code == 403


# --- Faults that are not attacks ---

WORKER = """
import asyncio, sys
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from src.services.audit_service import create_audit_log

async def main(url, n, crash):
    engine = create_async_engine(url)
    sessions = async_sessionmaker(engine, class_=AsyncSession, expire_on_commit=False)
    for i in range(n):
        async with sessions() as db:
            await create_audit_log(db, action="test.worker", description=f"entry {i}")
            if crash and i == n - 1:
                print("holding the lock", flush=True)
                await asyncio.sleep(60)
            await db.commit()

asyncio.run(main(sys.argv[1], int(sys.argv[2]), sys.argv[3] == "crash"))
"""


class TestCrashesAndRestarts:

    async def test_worker_killed_in_the_middle_of_a_write(self, lab):
        """kill -9 while holding the lock: the others go on, nothing is half saved."""
        def start(n, mode):
            return subprocess.Popen(
                [sys.executable, "-c", WORKER, lab.url.render_as_string(False), str(n), mode],
                cwd=ROOT, stdout=subprocess.PIPE, text=True,
            )

        crashing = start(5, "crash")
        line = await asyncio.to_thread(crashing.stdout.readline)
        assert "holding the lock" in line
        others = [start(20, "finish") for _ in range(4)]
        await asyncio.sleep(1.5)  # they are waiting for the lock now
        os.kill(crashing.pid, signal.SIGKILL)
        crashing.wait()
        for p in others:
            assert await asyncio.to_thread(p.wait, 25) == 0

        await lab.checkpoint()
        assert (await lab.verify())["valid"] is True
        # 4 finished entries of the killed worker, 80 of the others, 1 "started"
        assert len(await lab.entries()) == 85

    async def test_two_servers_checkpoint_at_once(self, lab):
        one, two = lab.checkpointer, Checkpointer(lab.sessions, lab.path)
        for _ in range(5):
            await lab.write(3)
            await asyncio.gather(one.run_once(), two.run_once(), lab.write(2))
        await one.run_once()
        assert (await lab.verify())["valid"] is True
        sizes = [c.size for c in read_checkpoints(lab.path)]
        assert sizes == sorted(set(sizes))
        assert sizes[-1] == 26

    async def test_half_a_line_after_a_crash(self, lab):
        await lab.write(3)
        await lab.checkpoint()
        with lab.path.open("ab") as f:
            f.write(b'{"size": 99, "sha')
        assert (await lab.verify())["valid"] is True
        await lab.write(1)
        await lab.checkpoint()
        assert [c.size for c in read_checkpoints(lab.path)] == [4, 5]

    async def test_quiet_day_still_gets_a_checkpoint(self, lab, monkeypatch):
        """So a missing checkpoint means something, also when nobody did anything."""
        await lab.write(3)
        await lab.checkpoint()
        await lab.checkpoint()
        assert len(read_checkpoints(lab.path)) == 1

        class Tomorrow(datetime):
            @classmethod
            def now(cls, tz=None):
                return datetime.now(tz) + timedelta(days=1)

        monkeypatch.setattr(audit_checkpoint, "datetime", Tomorrow)
        await lab.checkpoint()
        assert [c.size for c in read_checkpoints(lab.path)] == [4, 4]

    async def test_new_audit_key(self, lab, monkeypatch):
        """Entries and checkpoints from before the change stay valid."""
        old = settings.audit_log_hmac_key
        await lab.write(3)
        await lab.checkpoint()
        monkeypatch.setattr(settings, "audit_log_hmac_key", "the new key " + "x" * 32)
        assert "invalid_hmac" in {
            p["reason"] for p in (await scan_all(lab)).problems
        }
        monkeypatch.setattr(settings, "audit_log_hmac_old_keys", old)
        lab.checkpointer = Checkpointer(lab.sessions, lab.path)  # restart
        await lab.write(3)
        assert await lab.checkpoint() == []
        assert (await lab.verify())["valid"] is True

        # The old key is no longer good for new entries
        monkeypatch.setattr(settings, "audit_log_hmac_key", old)
        await lab.write(1)
        monkeypatch.setattr(settings, "audit_log_hmac_key", "the new key " + "x" * 32)
        assert await lab.reasons() == ["invalid_hmac"]

    async def test_upgrade_with_an_old_broken_chain(self, lab):
        """
        The old concurrency fault is written down once and doesn't stop
        checkpoints. A new problem still raises the alarm.
        """
        await lab.write(5)
        entries = await lab.entries()
        e = entries[4]
        e.previous_hash = entries[2].entry_hash
        await lab.attack(
            update(AuditLog).where(AuditLog.id == e.id).values(
                previous_hash=e.previous_hash,
                entry_hash=compute_hmac(_serialize_entry(**_signed_content(e))),
            )
        )
        assert await lab.checkpoint() == []
        started = (await lab.entries())[-1]
        assert started.context["earlier_problems"][0]["reason"] == "broken_chain"
        await lab.write(5)
        assert await lab.checkpoint() == []
        assert len(read_checkpoints(lab.path)) == 2
        assert await lab.reasons() == ["broken_chain"]  # still shown, as before

        await lab.attack(delete(AuditLog).where(AuditLog.sequence_number == 9))
        lab.checkpointer = Checkpointer(lab.sessions, lab.path)
        assert await lab.checkpoint()


async def scan_all(lab) -> ChainScan:
    async with lab.sessions() as db:
        return await scan_chain(db, ChainScan())


class TestWebhook:

    @pytest.fixture
    def receiver(self, monkeypatch):
        """Catches what would go to Slack, Discord or ntfy."""
        box = SimpleNamespace(received=[], status=200)

        def handle(request: httpx.Request) -> httpx.Response:
            box.received.append(json.loads(request.content)["text"])
            return httpx.Response(box.status)

        real = httpx.AsyncClient
        monkeypatch.setattr(
            audit_checkpoint.httpx, "AsyncClient",
            lambda **kw: real(transport=httpx.MockTransport(handle), **kw),
        )
        monkeypatch.setattr(
            settings, "audit_checkpoint_webhook_url", "https://hooks.example/secret-part"
        )
        return box

    async def test_newest_checkpoint_is_sent_once_per_interval(self, lab, receiver, tmp_path):
        await lab.checkpoint()
        for _ in range(3):
            await lab.write(1)
            await lab.checkpoint()
        assert len(receiver.received) == 1
        await lab.checkpointer.finish()  # and when the server stops
        assert len(receiver.received) == 2

        copy = tmp_path / "copy.jsonl"
        copy.write_text(receiver.received[-1] + "\n")
        log = await lab.export(tmp_path / "log.jsonl")
        assert run_tool(log, copy, our_public_key()).returncode == 0

    async def test_alarm_is_sent_at_once(self, lab, receiver):
        await lab.write(5)
        await lab.checkpoint()
        await lab.checkpoint()
        await lab.attack("TRUNCATE audit_logs")
        await lab.checkpoint()
        await lab.checkpoint()
        alarms = [m for m in receiver.received if m.startswith("AUDIT LOG CHANGED")]
        assert len(alarms) == 1

    async def test_failure_is_not_fatal_and_keeps_the_address_secret(
        self, lab, receiver, caplog
    ):
        receiver.status = 500
        await lab.write(2)
        await lab.checkpoint()
        await lab.checkpoint()
        await lab.write(1)
        assert await lab.checkpoint() == []
        assert "could not be sent" in caplog.text
        assert "secret-part" not in caplog.text
