"""Tests for ai_guardian_remediation.api.v1.cve_remediation"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ai_guardian_remediation.api.v1 import cve_remediation
from ai_guardian_remediation.api.v1.cve_remediation import BulkFixRequest

test_app = FastAPI()
test_app.include_router(cve_remediation.router)
client = TestClient(test_app)


VALID_PAYLOAD = {
    "token": "ghp_testtoken",
    "platform": "github",
    "organization": "myorg",
    "repository": "myrepo",
    "cve_id": "CVE-2024-12345",
    "package": "requests",
    "branch": "main",
    "message_type": "start_generate",
    "user_message": None,
    "user_email": None,
    "session_id": None,
    "id": None,
    "vulnerability_id": "vuln-cve-001",
    "team_id": "team-001",
    "scan_id": "scan-001",
    "project_id": "project-001",
    "project_name": "myproject",
}


_CVE_SVC_PATH = "ai_guardian_remediation.api.v1.cve_remediation.CVERemediationService"
_CVE_METHODS = ["generate_fix", "apply_fix"]


class TestCVEFixEndpointGenerate:
    def test_generate_mode_returns_200(self, make_api_mock_service):
        make_api_mock_service(_CVE_SVC_PATH, _CVE_METHODS)
        response = client.post("/cve-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 200

    def test_apply_mode_returns_200(self, make_api_mock_service):
        make_api_mock_service(_CVE_SVC_PATH, _CVE_METHODS)
        payload = {**VALID_PAYLOAD, "message_type": "start_apply"}
        response = client.post("/cve-remediation/v1/fix?mode=apply", json=payload)
        assert response.status_code == 200

    def test_invalid_mode_returns_422(self, make_api_mock_service):
        make_api_mock_service(_CVE_SVC_PATH, _CVE_METHODS)
        response = client.post("/cve-remediation/v1/fix?mode=bad", json=VALID_PAYLOAD)
        assert response.status_code == 422

    def test_missing_token_returns_422(self, make_api_mock_service):
        make_api_mock_service(_CVE_SVC_PATH, _CVE_METHODS)
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "token"}
        response = client.post("/cve-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 422

    def test_service_exception_returns_500(self, mocker):
        mocker.patch(_CVE_SVC_PATH, side_effect=RuntimeError("kaboom"))
        response = client.post("/cve-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 500

    def test_empty_session_id_normalized(self, make_api_mock_service):
        make_api_mock_service(_CVE_SVC_PATH, _CVE_METHODS)
        payload = {**VALID_PAYLOAD, "session_id": ""}
        response = client.post("/cve-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 200

    def test_followup_message_type(self, make_api_mock_service):
        make_api_mock_service(_CVE_SVC_PATH, _CVE_METHODS)
        payload = {**VALID_PAYLOAD, "message_type": "followup", "session_id": "sess-cve-1"}
        response = client.post("/cve-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 200

    def test_branch_optional(self, make_api_mock_service):
        make_api_mock_service(_CVE_SVC_PATH, _CVE_METHODS)
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "branch"}
        response = client.post("/cve-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 200


class TestFixRequest:
    @pytest.mark.parametrize("session_id,expected", [("", None), ("my-session", "my-session")])
    def test_session_id_normalization(self, session_id, expected):
        from ai_guardian_remediation.api.v1.cve_remediation import FixRequest
        req = FixRequest(
            token="tok", platform="github", organization="org", repository="repo",
            cve_id="CVE-2024-1", package="pkg", message_type="start_generate",
            session_id=session_id,
            vulnerability_id="vuln-1", team_id="team-1",
            scan_id="scan-1", project_id="project-1", project_name="myproject",
        )
        assert req.session_id == expected


class TestBulkFixRequest:
    def _make_payload(self, cve_ids):
        return {
            "token": "ghp_testtoken",
            "platform": "github",
            "organization": "myorg",
            "repository": "myrepo",
            "vulnerability_id": "vuln-cve-001",
            "team_id": "team-001",
            "cve_ids": cve_ids,
            "package": "requests",
            "message_type": "start_generate",
        }

    def test_duplicate_cves_are_removed(self):
        payload = self._make_payload([
            "CVE-2024-12345",
            "CVE-2024-12345",
            "CVE-2024-67890",
        ])

        request = BulkFixRequest(**payload)

        assert request.cve_ids == [
            "CVE-2024-12345",
            "CVE-2024-67890",
        ]

    def test_duplicate_cves_are_removed_case_insensitively(self):
        payload = self._make_payload([
            "CVE-2024-12345",
            "cve-2024-12345",
            "CVE-2024-67890",
        ])

        request = BulkFixRequest(**payload)

        assert request.cve_ids == [
            "CVE-2024-12345",
            "CVE-2024-67890",
        ]

    def test_normalization_logs_warning(self, caplog):
        with caplog.at_level("WARNING"):
            BulkFixRequest(**self._make_payload(["CVE-1", "cve-1", ""]))

        assert "cve_ids normalized" in caplog.text

    def test_blank_cves_are_removed(self):
        payload = self._make_payload([
            "CVE-2024-12345",
            "",
            "   ",
            "CVE-2024-67890",
        ])

        request = BulkFixRequest(**payload)

        assert request.cve_ids == [
            "CVE-2024-12345",
            "CVE-2024-67890",
        ]

    def test_only_duplicates_keep_first_occurrence(self):
        payload = self._make_payload([
            "CVE-2024-12345",
            "CVE-2024-12345",
            "CVE-2024-12345",
        ])

        request = BulkFixRequest(**payload)

        assert request.cve_ids == ["CVE-2024-12345"]

    def test_empty_cve_list_is_rejected(self):
        payload = self._make_payload([])

        with pytest.raises(ValueError, match="cve_ids must contain at least one"):
            BulkFixRequest(**payload)

    def test_cve_list_with_only_blanks_is_rejected(self):
        payload = self._make_payload(["", "   "])

        with pytest.raises(ValueError, match="cve_ids must contain at least one"):
            BulkFixRequest(**payload)

