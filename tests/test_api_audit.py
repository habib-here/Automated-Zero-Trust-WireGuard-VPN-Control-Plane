"""
Integration tests for audit logging endpoints.

Covers:
- GET  /api/v1/audit/logs (list logs, pagination, filtering)
- GET  /api/v1/audit/verify (chain integrity verification)
"""

import pytest
import httpx
from typing import Dict, List
from datetime import datetime

pytestmark = pytest.mark.api


class TestAuditLogs:
    """Audit log retrieval tests (GET /api/v1/audit/logs)."""

    async def test_audit_logs_list(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Get audit logs returns array of log entries."""
        response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert isinstance(data, list)

    async def test_audit_logs_has_required_fields(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Audit log entries have required fields."""
        response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"limit": 1},
        )

        assert response.status_code == 200
        data = response.json()

        if len(data) > 0:
            log = data[0]
            # Required fields
            assert "id" in log
            assert "sequence_number" in log
            assert "action" in log
            assert "severity" in log
            assert "description" in log
            assert "created_at" in log
            # Optional fields
            assert "actor_username" in log or log.get("actor_username") is None
            assert "actor_ip" in log or log.get("actor_ip") is None
            assert "log_hash" in log or log.get("log_hash") is None
            assert "previous_hash" in log or log.get("previous_hash") is None

    async def test_audit_logs_most_recent_first(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Audit logs are returned in reverse chronological order."""
        response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"limit": 10},
        )

        assert response.status_code == 200
        data = response.json()

        if len(data) > 1:
            # Check sequence numbers are descending
            for i in range(len(data) - 1):
                current_seq = data[i].get("sequence_number")
                next_seq = data[i + 1].get("sequence_number")
                if current_seq is not None and next_seq is not None:
                    assert current_seq >= next_seq

    async def test_audit_logs_limit_param(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Limit parameter restricts returned entries."""
        response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"limit": 5},
        )

        assert response.status_code == 200
        data = response.json()
        assert len(data) <= 5

    async def test_audit_logs_offset_param(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Offset parameter skips entries."""
        # Get first page
        response1 = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"limit": 10, "offset": 0},
        )

        # Get second page
        response2 = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"limit": 10, "offset": 10},
        )

        assert response1.status_code == 200
        assert response2.status_code == 200

        data1 = response1.json()
        data2 = response2.json()

        # Pages should be different (assuming > 10 logs exist)
        if len(data1) > 0 and len(data2) > 0:
            assert data1[0]["id"] != data2[0]["id"]

    async def test_audit_logs_large_limit_rejected(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Limit > 200 returns 422."""
        response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"limit": 500},
        )

        assert response.status_code == 422

    async def test_audit_logs_filter_by_action(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Filter by action type works."""
        response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"action": "auth.login_success"},
        )

        assert response.status_code == 200
        data = response.json()

        # All returned entries should match the action
        for log in data:
            assert log["action"] == "auth.login_success"

    async def test_audit_logs_filter_by_severity(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Filter by severity works."""
        response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"severity": "INFO"},
        )

        assert response.status_code == 200
        data = response.json()

        # All returned entries should match the severity
        for log in data:
            assert log["severity"] == "INFO"

    async def test_audit_logs_viewer_forbidden(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer cannot access audit logs (403 or 401)."""
        response = await client.get(
            "/api/v1/audit/logs",
            headers=viewer_headers,
        )

        # Audit logs typically require admin
        assert response.status_code in [401, 403]

    async def test_audit_logs_unauthorized(self, client: httpx.AsyncClient):
        """Audit logs without token returns 403."""
        response = await client.get("/api/v1/audit/logs")

        assert response.status_code == 403


class TestAuditChain:
    """Audit log chain integrity tests (GET /api/v1/audit/verify)."""

    async def test_audit_verify_structure(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Verify audit integrity returns expected structure."""
        response = await client.get(
            "/api/v1/audit/verify",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert "valid" in data
        assert "total_entries" in data
        assert "tampered_entries" in data
        assert isinstance(data["valid"], bool)
        assert isinstance(data["total_entries"], int)
        assert isinstance(data["tampered_entries"], list)

    async def test_audit_verify_initial_state(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Fresh database should have valid audit chain."""
        response = await client.get(
            "/api/v1/audit/verify",
            headers=admin_headers,
        )

        assert response.status_code == 200
        data = response.json()
        assert data["valid"] is True
        assert data["total_entries"] > 0
        assert len(data["tampered_entries"]) == 0

    async def test_audit_verify_chain_continuity(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Each log entry's previous_hash matches previous entry's log_hash."""
        # Get logs
        response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"limit": 100},
        )

        assert response.status_code == 200
        logs = response.json()

        # Logs are in reverse chronological order, so reverse them
        logs_chronological = list(reversed(logs))

        # Check hash chain continuity
        for i in range(len(logs_chronological) - 1):
            current_log = logs_chronological[i]
            next_log = logs_chronological[i + 1]

            # The next log's previous_hash should match current's log_hash
            if "log_hash" in current_log and "previous_hash" in next_log:
                assert next_log["previous_hash"] == current_log["log_hash"]

    async def test_audit_verify_viewer_forbidden(
        self, client: httpx.AsyncClient, viewer_headers: Dict[str, str]
    ):
        """Viewer cannot verify audit (403 or 401)."""
        response = await client.get(
            "/api/v1/audit/verify",
            headers=viewer_headers,
        )

        # Verify is computationally expensive, typically admin-only
        assert response.status_code in [401, 403]

    async def test_audit_verify_unauthorized(self, client: httpx.AsyncClient):
        """Audit verify without token returns 403."""
        response = await client.get("/api/v1/audit/verify")

        assert response.status_code == 403

    async def test_audit_logs_immutable(
        self, client: httpx.AsyncClient, admin_headers: Dict[str, str]
    ):
        """Audit logs are append-only (no DELETE/PUT/PATCH endpoints exist)."""
        # Try to modify a log (should fail)
        logs_response = await client.get(
            "/api/v1/audit/logs",
            headers=admin_headers,
            params={"limit": 1},
        )

        if logs_response.status_code == 200 and len(logs_response.json()) > 0:
            log_id = logs_response.json()[0]["id"]

            # Try to delete (should 404 or 405)
            response = await client.delete(
                f"/api/v1/audit/logs/{log_id}",
                headers=admin_headers,
            )
            assert response.status_code in [404, 405]

            # Try to update (should 404 or 405)
            response = await client.put(
                f"/api/v1/audit/logs/{log_id}",
                headers=admin_headers,
                json={"description": "modified"},
            )
            assert response.status_code in [404, 405]
