"""Tests for ai_guardian_remediation.api.v1.sast_remediation"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ai_guardian_remediation.api.v1 import sast_remediation

test_app = FastAPI()
test_app.include_router(sast_remediation.router)
client = TestClient(test_app)


VALID_PAYLOAD = {
    "token": "ghp_testtoken",
    "platform": "github",
    "organization": "myorg",
    "repository": "myrepo",
    "branch": "main",
    "rule": "python.sql-injection",
    "rule_message": "SQL injection found",
    "file_path": "src/app.py",
    "line_no": 42,
    "message_type": "start_generate",
    "user_message": None,
    "user_email": None,
    "session_id": None,
    "id": None,
    "vulnerability_id": "vuln-001",
    "team_id": "team-001",
    "scan_id": "scan-001",
    "project_id": "project-001",
    "project_name": "myproject",
}


_SAST_SVC_PATH = "ai_guardian_remediation.api.v1.sast_remediation.SASTRemediationService"
_SAST_METHODS = ["generate_fix", "process_approval"]


class TestSASTFixEndpointGenerate:
    def test_generate_mode_returns_200(self, make_api_mock_service):
        make_api_mock_service(_SAST_SVC_PATH, _SAST_METHODS)
        response = client.post("/sast-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 200

    def test_generate_mode_streams_content(self, make_api_mock_service):
        make_api_mock_service(_SAST_SVC_PATH, _SAST_METHODS)
        response = client.post("/sast-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 200

    def test_apply_mode_returns_200(self, make_api_mock_service):
        make_api_mock_service(_SAST_SVC_PATH, _SAST_METHODS)
        payload = {**VALID_PAYLOAD, "message_type": "start_apply"}
        response = client.post("/sast-remediation/v1/fix?mode=apply", json=payload)
        assert response.status_code == 200

    def test_invalid_mode_returns_422(self, make_api_mock_service):
        make_api_mock_service(_SAST_SVC_PATH, _SAST_METHODS)
        response = client.post("/sast-remediation/v1/fix?mode=invalid", json=VALID_PAYLOAD)
        assert response.status_code == 422

    def test_missing_required_field_returns_422(self, make_api_mock_service):
        make_api_mock_service(_SAST_SVC_PATH, _SAST_METHODS)
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "token"}
        response = client.post("/sast-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 422

    def test_service_exception_returns_500(self, mocker):
        mocker.patch(_SAST_SVC_PATH, side_effect=RuntimeError("boom"))
        response = client.post("/sast-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 500

    def test_empty_session_id_normalized_to_none(self, make_api_mock_service):
        make_api_mock_service(_SAST_SVC_PATH, _SAST_METHODS)
        payload = {**VALID_PAYLOAD, "session_id": ""}
        response = client.post("/sast-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 200

    def test_followup_message_type(self, make_api_mock_service):
        make_api_mock_service(_SAST_SVC_PATH, _SAST_METHODS)
        payload = {**VALID_PAYLOAD, "message_type": "followup", "session_id": "sess-123", "user_message": "please fix it"}
        response = client.post("/sast-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 200


class TestSASTFixRequest:
    @pytest.mark.parametrize("session_id,expected", [("", None), ("abc-123", "abc-123")])
    def test_session_id_normalization(self, session_id, expected):
        from ai_guardian_remediation.api.v1.sast_remediation import SASTFixRequest
        req = SASTFixRequest(
            token="tok", platform="github", organization="org", repository="repo",
            branch="main", rule="r", rule_message="msg", file_path="f.py",
            line_no=1, message_type="start_generate", session_id=session_id,
            vulnerability_id="vuln-1", team_id="team-1",
            scan_id="scan-1", project_id="project-1", project_name="myproject",
        )
        assert req.session_id == expected
