"""Tests for the BIR route that has no Dockerfile: ai_guardian_remediation.api.v1.bir_remediation"""
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ai_guardian_remediation.api.v1 import bir_remediation
from ai_guardian_remediation.api.v1.bir_remediation import FixWithoutDockerfileRequest

test_app = FastAPI()
test_app.include_router(bir_remediation.router)
client = TestClient(test_app)

URL = "/bir-remediation/v1/without-dockerfile"
SERVICE = "ai_guardian_remediation.api.v1.bir_remediation.BIRWithoutDockerfileService"

PAYLOAD = {
    "team_id": "team-1",
    "id": "rem-1",
    "vulnerability_id": "CVE-2024-1",
    "message_type": "start_generate",
    "user_email": "u@x.com",
    "component": "postgresql",
    "version": "13.21",
    "purl": "pkg:generic/postgresql@13.21",
    "vulnerabilities": [{"vulnerability": "CVE-2024-1", "severity": "HIGH"}],
    "scan_id": "scan-1",
    "project_id": "0x1",
    "project_name": "p",
    "scan_type": "BIR",
    "repository": "opsmx11/ssd-db",
    "artifact_name": "docker.io/opsmx11/ssd-db",
    "artifact_tag": "2025-04-00",
    "artifact_sha": "sha256:" + "a" * 64,
}


def test_route_is_next_to_the_existing_one():
    paths = [route.path for route in bir_remediation.router.routes]
    assert "/bir-remediation/v1/fix" in paths
    assert URL in paths


def test_valid_request_streams(make_api_mock_service):
    service = make_api_mock_service(SERVICE, ["generate_fix"])
    response = client.post(URL, json=PAYLOAD)
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("text/event-stream")
    service.generate_fix.assert_called_once_with(None, "start_generate", None)


def test_service_gets_the_image_and_the_history_fields(mocker):
    service_class = mocker.patch(SERVICE)
    service_class.return_value.generate_fix.return_value = iter([])
    client.post(URL, json=PAYLOAD)
    kwargs = service_class.call_args.kwargs
    assert "image" not in kwargs
    assert (kwargs["artifact_name"], kwargs["artifact_tag"]) == ("docker.io/opsmx11/ssd-db", "2025-04-00")
    assert kwargs["registry_auth"] is None
    assert kwargs["component"] == "postgresql" and kwargs["version"] == "13.21"
    assert kwargs["scan_id"] == "scan-1" and kwargs["project_id"] == "0x1"
    assert kwargs["repository"] == "opsmx11/ssd-db"
    assert "dockerfile" not in kwargs


def test_registry_login_goes_to_the_service_as_plain_values(mocker):
    service_class = mocker.patch(SERVICE)
    service_class.return_value.generate_fix.return_value = iter([])
    client.post(URL, json={**PAYLOAD, "registry_auth": {"username": "u", "password": "s3cret"}})
    assert service_class.call_args.kwargs["registry_auth"] == {"username": "u", "password": "s3cret"}


def test_password_is_not_shown_when_the_request_is_printed():
    request = FixWithoutDockerfileRequest(**{**PAYLOAD, "registry_auth": {"username": "u", "password": "s3cret"}})
    assert "s3cret" not in repr(request)
    assert "s3cret" not in str(request)
    assert "s3cret" not in request.model_dump_json()


def test_followup_is_accepted(make_api_mock_service):
    service = make_api_mock_service(SERVICE, ["generate_fix"])
    response = client.post(URL, json={**PAYLOAD, "message_type": "followup", "user_message": "why?", "session_id": "s1"})
    assert response.status_code == 200
    service.generate_fix.assert_called_once_with("s1", "followup", "why?")


def test_empty_session_id_is_none(make_api_mock_service):
    service = make_api_mock_service(SERVICE, ["generate_fix"])
    client.post(URL, json={**PAYLOAD, "session_id": ""})
    assert service.generate_fix.call_args.args[0] is None


class TestValidation:
    def test_start_apply_is_not_supported(self):
        assert client.post(URL, json={**PAYLOAD, "message_type": "start_apply"}).status_code == 422

    def test_image_needs_a_sha(self):
        body = {k: v for k, v in PAYLOAD.items() if k != "artifact_sha"}
        assert client.post(URL, json=body).status_code == 422

    def test_a_sha_alone_is_enough(self, make_api_mock_service):
        make_api_mock_service(SERVICE, ["generate_fix"])
        body = {k: v for k, v in PAYLOAD.items() if k != "artifact_tag"}
        body["artifact_sha"] = "sha256:" + "a" * 64
        assert client.post(URL, json=body).status_code == 200

    def test_image_name_is_required(self):
        assert client.post(URL, json={**PAYLOAD, "artifact_name": " "}).status_code == 422

    def test_there_is_no_dockerfile_field_to_send(self, make_api_mock_service):
        make_api_mock_service(SERVICE, ["generate_fix"])
        assert client.post(URL, json={**PAYLOAD, "dockerfile": "FROM x"}).status_code == 200

    def test_required_fields(self):
        for field in ("vulnerability_id", "artifact_name", "component", "version", "purl", "vulnerabilities", "message_type"):
            body = {k: v for k, v in PAYLOAD.items() if k != field}
            assert client.post(URL, json=body).status_code == 422, field

    def test_service_failure_is_a_500(self, mocker):
        mocker.patch(SERVICE, side_effect=RuntimeError("boom"))
        response = client.post(URL, json=PAYLOAD)
        assert response.status_code == 500
        assert response.json()["detail"] == "Internal server error"


def test_sbom_details_is_optional_and_goes_to_the_service(mocker):
    service_class = mocker.patch(SERVICE)
    service_class.return_value.generate_fix.return_value = iter([])
    details = {"category": "os", "depends_on": ["apt"]}
    assert client.post(URL, json={**PAYLOAD, "sbom_details": details}).status_code == 200
    assert service_class.call_args.kwargs["sbom_details"] == details
    assert client.post(URL, json=PAYLOAD).status_code == 200
    assert service_class.call_args.kwargs["sbom_details"] is None
