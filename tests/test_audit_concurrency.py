"""
Audit log tests under real concurrent load.

These send simultaneous requests to the running API, which writes to
PostgreSQL. A mocked or single-connection database would hide the problem
they guard against: two writers extending the same audit record at once.
"""

import asyncio
from typing import Dict
from uuid import uuid4

import httpx
import pytest

from tests.conftest import BASE_URL, wg_pubkey

pytestmark = pytest.mark.api


async def create_peers(client: httpx.AsyncClient, headers: Dict[str, str], n: int):
    """Create n devices at the same moment. Returns the responses."""
    bodies = [
        {"name": f"audit-{uuid4().hex[:12]}", "public_key": wg_pubkey()}
        for _ in range(n)
    ]
    return await asyncio.gather(
        *(client.post("/api/v1/peers/", headers=headers, json=b) for b in bodies)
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


@pytest.fixture
async def busy_client():
    """Client that opens as many connections as the test needs."""
    limits = httpx.Limits(max_connections=None)
    async with httpx.AsyncClient(base_url=BASE_URL, timeout=30, limits=limits) as c:
        yield c


class TestConcurrentAuditWrites:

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
        responses = await asyncio.gather(*(
            busy_client.post(
                "/api/v1/auth/login",
                json={"username": n, "password": "WrongPass@12345"},
            )
            for n in names
        ))
        assert {r.status_code for r in responses} == {401}

        logs = await find_logs(busy_client, admin_headers, "auth.login_failed")
        logged = [
            log["context"]["username"]
            for log in logs
            if log["context"] and log["context"].get("username") in names
        ]
        assert sorted(logged) == sorted(names)
        await assert_chain_valid(busy_client, admin_headers)
