"""
Audit Checkpoints — signed statements about the audit log, kept outside the database.

A checkpoint says: "at this time the log had N entries, and the SHA-256 of
those entries, exported as lines, is X". It is signed with Ed25519.

Why: whoever can write to the database can delete the newest entries, empty the
table or put back an old copy, and what is left still looks like a valid chain.
None of these can match a checkpoint that was saved somewhere else.

- A checkpoint is saved within seconds of a new entry, and once a day when
  nothing happens, so a missing one stands out
- The log is compared with the last checkpoint before a new one is signed, so a
  changed log never gets a fresh signature
- The file protects against database access. Against someone who controls this
  server, only the copies help that already left it (webhook, log collector,
  download). See docs/decisions/audit-log.md
"""

import asyncio
import base64
import json
import logging
import os
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional

import httpx
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import select, text
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from config.security_config import settings
from src.models.audit_log import AuditLog, AuditSeverity
from src.services.audit_service import (
    ChainScan,
    create_audit_log,
    export_line,
    scan_chain,
)

logger = logging.getLogger(__name__)
# httpx logs every address it calls, and a webhook address is a secret
logging.getLogger("httpx").setLevel(logging.WARNING)

CHECKPOINT_TYPE = "wg-control-plane/audit-checkpoint/v1"
CHECKPOINT_LOCK = 0x43484B50  # "CHKP", see AUDIT_CHAIN_LOCK

CHECK_EVERY = 5  # seconds
DAY = 24 * 60 * 60


@dataclass(frozen=True)
class Checkpoint:
    size: int
    sha256: str
    time: str


# --- Signing ---

def signing_key(secret: str) -> Ed25519PrivateKey:
    """
    Derive the checkpoint key from an audit HMAC key (HKDF, RFC 5869), so there
    is no second secret to create, store and rotate.
    """
    seed = HKDF(
        algorithm=hashes.SHA256(), length=32, salt=None, info=CHECKPOINT_TYPE.encode()
    ).derive(secret.encode())
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key(key: Ed25519PrivateKey) -> str:
    return base64.b64encode(key.public_key().public_bytes_raw()).decode()


def signed_bytes(checkpoint: Dict[str, Any]) -> bytes:
    """The exact bytes that are signed: everything but the signature itself."""
    content = {k: v for k, v in checkpoint.items() if k != "signature"}
    return json.dumps(content, sort_keys=True, separators=(",", ":")).encode()


def make_checkpoint(size: int, sha256: str) -> bytes:
    """Create a signed checkpoint line."""
    key = signing_key(settings.audit_log_hmac_key)
    checkpoint = {
        "type": CHECKPOINT_TYPE,
        "size": size,
        "sha256": sha256,
        "time": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "key": public_key(key),
    }
    signature = key.sign(signed_bytes(checkpoint))
    checkpoint["signature"] = base64.b64encode(signature).decode()
    return json.dumps(checkpoint, sort_keys=True).encode() + b"\n"


def _parse(line: bytes) -> Checkpoint:
    data = json.loads(line)
    return Checkpoint(size=data["size"], sha256=data["sha256"], time=data["time"])


def check_signature(line: bytes) -> Checkpoint:
    """Return the checkpoint, or raise ValueError if one of our keys didn't sign it."""
    try:
        data = json.loads(line)
        if data["key"] not in {public_key(signing_key(k)) for k in settings.audit_hmac_keys}:
            raise ValueError("signed with an unknown key")
        key = Ed25519PublicKey.from_public_bytes(base64.b64decode(data["key"]))
        key.verify(base64.b64decode(data["signature"]), signed_bytes(data))
        return _parse(line)
    except (InvalidSignature, KeyError, TypeError) as e:
        raise ValueError(f"not a valid checkpoint: {type(e).__name__}") from e


# --- File ---

def _complete_lines(data: bytes) -> List[bytes]:
    """A crash can leave half a line at the end. It was never a checkpoint."""
    return data[: data.rfind(b"\n") + 1].splitlines()


def _newest_line(path: Path) -> Optional[bytes]:
    try:
        with path.open("rb") as f:
            f.seek(max(0, path.stat().st_size - 4096))
            lines = _complete_lines(f.read())
            return lines[-1] if lines else None
    except FileNotFoundError:
        return None


def read_checkpoints(path: Path) -> List[Checkpoint]:
    """
    Read all checkpoints, oldest first. Raises ValueError if the file was damaged.
    Only the newest signature is checked, to stay fast: every older checkpoint is
    compared with the log anyway.
    """
    try:
        lines = _complete_lines(path.read_bytes())
    except FileNotFoundError:
        return []
    if lines:
        check_signature(lines[-1])
    try:
        return [_parse(line) for line in lines]
    except (KeyError, TypeError, json.JSONDecodeError) as e:
        raise ValueError("a line in the checkpoint file is not a checkpoint") from e


def _append(path: Path, line: bytes) -> None:
    """Add a line and make sure it is on the disk."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("ab+") as f:
        size = f.seek(0, os.SEEK_END)
        start = f.seek(max(0, size - 4096))
        complete = start + f.read().rfind(b"\n") + 1
        if complete != size:
            f.truncate(complete)  # half a line from a crash
        f.write(line)
        f.flush()
        os.fsync(f.fileno())


# --- The background task ---

class Checkpointer:
    """Keeps the checkpoint file up to date and raises the alarm when the log changed."""

    def __init__(self, sessions: async_sessionmaker, path: Path):
        self.sessions = sessions
        self.path = path
        self._scan: Optional[ChainScan] = None
        self._scan_started = 0.0
        self._published: Optional[str] = None
        self._published_at = 0.0

    async def run_once(self) -> List[Dict[str, Any]]:
        """
        Check the log and save a checkpoint if there is something new.
        Output: problems found. Nothing is signed while there are any.
        """
        async with self.sessions() as turn, self.sessions() as db:
            # One worker at a time. The others try again in a few seconds.
            mine = await turn.scalar(
                text("SELECT pg_try_advisory_xact_lock(:key)"), {"key": CHECKPOINT_LOCK}
            )
            return await self._check_and_sign(db) if mine else []

    async def _check_and_sign(self, db: AsyncSession) -> List[Dict[str, Any]]:
        newest = _newest_line(self.path)
        if newest is None:
            await self._start(db)
            return []
        last = check_signature(newest)

        scan = await self._read_new_entries(db, last)
        problems = scan.new_problems()
        if problems:
            self._scan = None  # look at everything again next time
            await self._alarm(problems)
            return problems

        age = datetime.now(timezone.utc) - datetime.fromisoformat(last.time)
        if scan.size > last.size or age.total_seconds() >= DAY:
            self._save(scan)
        await self._publish()
        return []

    async def _read_new_entries(self, db: AsyncSession, last: Checkpoint) -> ChainScan:
        scan = self._scan
        # Once a day, and whenever something doesn't fit, read the whole log again
        if (
            scan is None
            or time.monotonic() - self._scan_started > DAY
            or not await self._still_there(db, scan)
        ):
            scan = ChainScan(read_checkpoints(self.path))
            self._scan_started = time.monotonic()
        else:
            scan.expect(last)
        self._scan = await scan_chain(db, scan)
        return self._scan

    @staticmethod
    async def _still_there(db: AsyncSession, scan: ChainScan) -> bool:
        """Is the last entry we read still in the log, unchanged?"""
        entry = await db.scalar(
            select(AuditLog).where(AuditLog.sequence_number == scan.last_sequence)
        )
        return entry is not None and export_line(entry) == scan.last_line

    async def _start(self, db: AsyncSession) -> None:
        """
        First run, or the checkpoint file is gone. Both are recorded in the log
        itself, together with any problems that were there before.
        """
        scan = await scan_chain(db, ChainScan())
        await create_audit_log(
            db,
            action="audit.checkpoints_started",
            description=(
                f"Checkpoints of the audit log started. "
                f"{scan.size} earlier entries, {len(scan.problems)} earlier problems"
            ),
            severity=AuditSeverity.WARNING if scan.size else AuditSeverity.INFO,
            context={
                "earlier_entries": scan.size,
                "earlier_problems": scan.problems[:50],
            },
        )
        await db.commit()
        self._save(await scan_chain(db, scan))
        self._scan = None

    def _save(self, scan: ChainScan) -> None:
        _append(self.path, make_checkpoint(scan.size, scan.digest.hexdigest()))

    # --- Copies outside this server ---

    async def _publish(self) -> None:
        """Send the newest checkpoint away, at most once per interval."""
        wait = settings.audit_checkpoint_publish_minutes * 60
        if self._published and time.monotonic() - self._published_at < wait:
            return
        line = _newest_line(self.path).decode()
        if line != self._published:
            await self._send(line)
            self._published, self._published_at = line, time.monotonic()

    async def _alarm(self, problems: List[Dict[str, Any]]) -> None:
        first = problems[0]
        message = (
            f"AUDIT LOG CHANGED: {first['reason']} at entry {first['sequence_number']}, "
            f"{len(problems)} problem(s). No new checkpoints until this is resolved. "
            f"See 'When the check fails' in docs/SECURITY.md"
        )
        logger.critical(message)
        wait = settings.audit_checkpoint_publish_minutes * 60
        if self._published != message or time.monotonic() - self._published_at >= wait:
            await self._send(message, log=False)
            self._published, self._published_at = message, time.monotonic()

    @staticmethod
    async def _send(message: str, log: bool = True) -> None:
        if log:
            logger.info(f"Audit checkpoint: {message}")
        if not settings.audit_checkpoint_webhook_url:
            return
        try:
            async with httpx.AsyncClient(timeout=10) as client:
                # Slack reads "text", Discord reads "content", ntfy shows both
                r = await client.post(
                    settings.audit_checkpoint_webhook_url,
                    json={"text": message, "content": message},
                )
                r.raise_for_status()
        except httpx.HTTPError as e:
            # Not the error text: it can hold the address
            logger.error(f"Audit checkpoint could not be sent: {type(e).__name__}")

    async def run_forever(self) -> None:
        while True:
            pause = CHECK_EVERY
            try:
                if await self.run_once():
                    pause = 60
            except Exception as e:
                logger.critical(f"No audit checkpoint could be saved: {type(e).__name__}: {e}")
                pause = 60
            await asyncio.sleep(pause)


    async def finish(self) -> None:
        """Cover and send the last entries before the server stops."""
        self._published_at = -float("inf")
        await self.run_once()
