"""Tests for ai_guardian_remediation.api.v1.history"""
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ai_guardian_remediation.api.v1 import history

test_app = FastAPI()
test_app.include_router(history.router)
client = TestClient(test_app)

COMMON_FIELDS = {
    "project_name",
    "project_id",
    "vulnerability_id",
    "scan_id",
    "scan_type",
    "rule_name",
    "rule_message",
    "vulnerability_description",
    "status",
    "severity",
    "conversation",
    "session_id",
    "context_type",
    "started_by",
    "team_id",
    "integrator_account_id",
    "start_time",
    "pr_link",
    "agent_name",
    "provider",
}


def _remediation(**overrides):
    fields = dict(
        status="FIX_GENERATED",
        conversation=["data: {}"],
        session_id="sess-1",
        context_type="PROJECT",
        started_by="user@example.com",
        team_id="team-1",
        integrator_account_id=None,
        created_at=datetime(2026, 10, 12, tzinfo=timezone.utc),
        pr_link=None,
        agent_name=None,
        provider="claude_code",
    )
    fields.update(overrides)
    return SimpleNamespace(**fields)


def _vulnerability(details, **overrides):
    fields = dict(
        vulnerability_id="vuln-1",
        scan_id="scan-1",
        type="SAST",
        rule_name=None,
        rule_message=None,
        vulnerability_description=None,
        severity="HIGH",
        vulnerability_details=details,
    )
    fields.update(overrides)
    return SimpleNamespace(**fields)


@pytest.fixture
def history_rows(mocker):
    """Patch the DB session so the history query returns the given rows."""
    rows = []
    session = mocker.MagicMock()
    query = session.query.return_value
    for method in ("join", "outerjoin", "filter", "order_by"):
        getattr(query, method).return_value = query
    query.all.side_effect = lambda: rows
    mocker.patch(
        "ai_guardian_remediation.storage.db.db.Session",
        return_value=session,
    )
    return rows


def _get_history():
    response = client.get("/history/v1/remediations?team_id=team-1")
    assert response.status_code == 200
    return response.json()


class TestHistoryFields:
    def test_sast_returns_its_detail_fields(self, history_rows):
        details = {
            "rule": "python.sql-injection",
            "rule_message": "SQL injection",
            "file_path": "app.py",
            "line_no": 42,
            "platform": "github",
            "organization": "org",
            "repository": "repo",
            "branch": "main",
        }
        history_rows.append((
            _vulnerability(details, rule_name="python.sql-injection", rule_message="SQL injection"),
            _remediation(agent_name="SAST"),
            SimpleNamespace(project_id="proj-1"),
            SimpleNamespace(project_id="proj-1", project_name="payments"),
        ))

        [entry] = _get_history()

        assert set(entry) == COMMON_FIELDS | {
            "rule", "file_path", "line_number", "platform",
            "organization", "repository", "branch",
        }
        assert entry["line_number"] == 42
        assert entry["project_id"] == "proj-1"
        assert entry["project_name"] == "payments"
        assert entry["agent_name"] == "SAST"
        # No CVE or cloud fields on a SAST entry.
        assert "cve_id" not in entry
        assert "cloud_provider" not in entry

    def test_cve_returns_its_detail_fields(self, history_rows):
        details = {
            "cve_id": "CVE-2024-1234",
            "package": "requests",
            "platform": "github",
            "organization": "org",
            "repository": "repo",
            "branch": "main",
        }
        history_rows.append((
            _vulnerability(details, type="SCA"),
            _remediation(),
            None,
            None,
        ))

        [entry] = _get_history()

        assert set(entry) == COMMON_FIELDS | set(details)
        assert entry["cve_id"] == "CVE-2024-1234"
        assert entry["package"] == "requests"
        assert "file_path" not in entry
        assert "line_number" not in entry

    def test_cspm_without_project_returns_cloud_fields_and_nulls(self, history_rows):
        details = {
            "rule": None,
            "rule_message": None,
            "file_path": None,
            "line_no": None,
            "artifact_sha": None,
            "commit_sha": None,
            "item_id": "aws.ec2.us-west-2",
            "cloud_provider": "aws",
            "cloud_name": "San-account",
            "service_name": "ec2",
            "affected_resource": "us-west-2",
            "details": '{"region": "us-west-2"}',
            "platform": None,
            "organization": None,
            "repository": None,
            "branch": None,
        }
        history_rows.append((
            _vulnerability(
                details,
                vulnerability_id="AWS:EC2:ebs-default-encryption-disabled",
                type="CSPM",
            ),
            _remediation(agent_name="CSPM", context_type="CLOUD"),
            SimpleNamespace(project_id=None),
            None,
        ))

        [entry] = _get_history()

        # Raw cloud resource data is stored but not exposed by the history API.
        hidden = {"item_id", "affected_resource", "details"}
        expected = (COMMON_FIELDS | set(details) | {"line_number"}) - {"line_no"} - hidden
        assert set(entry) == expected
        assert entry["cloud_provider"] == "aws"
        assert entry["cloud_name"] == "San-account"
        assert entry["service_name"] == "ec2"
        assert hidden.isdisjoint(entry)
        # Null values are returned, not dropped.
        assert entry["project_id"] is None
        assert entry["project_name"] is None
        assert entry["pr_link"] is None
        assert entry["repository"] is None
        assert entry["line_number"] is None

    def test_bir_returns_its_detail_fields(self, history_rows):
        details = {
            "component": "openssl",
            "version": "3.0.1",
            "purl": "pkg:deb/debian/openssl@3.0.1",
            "category": "os",
            "in_dockerfile": True,
            "line_number": 7,
            "docker_instruction": "RUN apt-get install openssl",
            "vulnerabilities": [{"id": "CVE-2024-1234"}],
            "artifact_tag": "v1.2.3",
            "artifact_sha": "sha256:abc123",
            "artifact_name": "opsmx/demo-app",
            "repository": "opsmx/demo-app",
        }
        history_rows.append((
            _vulnerability(details, type=None),
            _remediation(agent_name="BIR"),
            None,
            None,
        ))

        [entry] = _get_history()

        assert set(entry) == COMMON_FIELDS | set(details)
        assert entry["line_number"] == 7
        assert entry["vulnerabilities"] == [{"id": "CVE-2024-1234"}]
        assert entry["artifact_tag"] == "v1.2.3"
        assert entry["repository"] == "opsmx/demo-app"
        assert entry["artifact_sha"] == "sha256:abc123"
        assert entry["artifact_name"] == "opsmx/demo-app"
        assert entry["team_id"] == "team-1"

    def test_unlisted_detail_keys_are_not_returned(self, history_rows):
        history_rows.append((
            _vulnerability({
                "cve_id": "CVE-2024-1234",
                "token": "secret",
                "internal_notes": "not for the UI",
            }),
            _remediation(),
            None,
            None,
        ))

        [entry] = _get_history()

        assert set(entry) == COMMON_FIELDS | {"cve_id"}

    def test_detail_keys_do_not_overwrite_common_fields(self, history_rows):
        history_rows.append((
            _vulnerability(
                {"rule_message": "from details", "scan_id": "other"},
                rule_message="from column",
            ),
            _remediation(),
            None,
            None,
        ))

        [entry] = _get_history()

        assert entry["rule_message"] == "from column"
        assert entry["scan_id"] == "scan-1"

    def test_missing_details_returns_common_fields_only(self, history_rows):
        history_rows.append((_vulnerability(None), _remediation(), None, None))

        [entry] = _get_history()

        assert set(entry) == COMMON_FIELDS


class TestHistoryScanType:
    @pytest.mark.parametrize("agent_name", ["CSPM", "BIR"])
    def test_null_scan_type_falls_back_to_agent_name(self, history_rows, agent_name):
        history_rows.append((
            _vulnerability({}, type=None),
            _remediation(agent_name=agent_name),
            None,
            None,
        ))

        [entry] = _get_history()

        assert entry["scan_type"] == agent_name

    def test_stored_scan_type_is_kept(self, history_rows):
        history_rows.append((
            _vulnerability({}, type="CLOUD"),
            _remediation(agent_name="CSPM"),
            None,
            None,
        ))

        [entry] = _get_history()

        assert entry["scan_type"] == "CLOUD"

    def test_null_cve_scan_type_is_vulnerability_analysis(self, history_rows):
        history_rows.append((
            _vulnerability({"cve_id": "CVE-1, CVE-2"}, type=None),
            _remediation(agent_name="CVE"),
            None,
            None,
        ))

        [entry] = _get_history()

        assert entry["scan_type"] == "Vulnerability Analysis"

    @pytest.mark.parametrize("agent_name", ["SAST", "CBOM", "CVE-NLI", None])
    def test_other_types_keep_null_scan_type(self, history_rows, agent_name):
        history_rows.append((
            _vulnerability({}, type=None),
            _remediation(agent_name=agent_name),
            None,
            None,
        ))

        [entry] = _get_history()

        assert entry["scan_type"] is None
