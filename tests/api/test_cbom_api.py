"""Tests for ai_guardian_remediation.api.cbom_remediation"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ai_guardian_remediation.api import cbom_remediation

test_app = FastAPI()
test_app.include_router(cbom_remediation.router)
client = TestClient(test_app)


# A quantum-vulnerable finding (MD5) with two code sites — the shape SSD forwards.
VALID_PAYLOAD = {
    "token": "ghp_testtoken",
    "platform": "github",
    "organization": "Rajesh-Sangepu",
    "repository": "cassandra",
    "branch": "trunk",
    "message_type": "start_generate",
    "team_id": "team-001",
    "scan_id": "scan-001",
    "project_id": "project-001",
    "project_name": "cassandra",
    "vulnerability_id": "crypto-asset-bebae1389c260129",  # the bom-ref
    "asset_name": "MD5",
    "asset_type": "algorithm",
    "primitive": "hash",
    "description": "MD5 message digest. Disallowed for all security uses.",
    "location": [
        "https://github.com/Rajesh-Sangepu/cassandra/blob/trunk/src/java/org/apache/cassandra/utils/MD5Digest.java#L49",
        "https://github.com/Rajesh-Sangepu/cassandra/blob/trunk/src/java/org/apache/cassandra/dht/RandomPartitioner.java#L78",
    ],
    "oid": "1.2.840.113549.2.5",
    "nist_status": "disallowed",
    "quantum_safe": False,
    "compliance": "quantum-vulnerable",
    "quantum_risk_status": "quantum-vulnerable",
    "quantum_risk_severity": "critical",
    "technique": "classical-break",
    # SSD serializes these empty (Go has no omitempty); must be tolerated.
    "file_path": "",
    "line_no": 0,
}


_CBOM_SVC_PATH = "ai_guardian_remediation.api.cbom_remediation.CBOMRemediationService"
_CBOM_METHODS = ["generate_fix", "process_approval"]


class TestCBOMFixEndpoint:
    def test_generate_mode_returns_200(self, make_api_mock_service):
        make_api_mock_service(_CBOM_SVC_PATH, _CBOM_METHODS)
        response = client.post("/cbom-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 200

    def test_apply_mode_returns_200(self, make_api_mock_service):
        make_api_mock_service(_CBOM_SVC_PATH, _CBOM_METHODS)
        payload = {**VALID_PAYLOAD, "message_type": "start_apply"}
        response = client.post("/cbom-remediation/v1/fix?mode=apply", json=payload)
        assert response.status_code == 200

    def test_quantum_safe_asset_rejected_400(self, make_api_mock_service):
        """The gate: a quantum-safe asset has nothing to migrate -> 400 before any work."""
        make_api_mock_service(_CBOM_SVC_PATH, _CBOM_METHODS)
        payload = {**VALID_PAYLOAD, "asset_name": "AES", "quantum_safe": True}
        response = client.post("/cbom-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 400

    def test_missing_location_returns_422(self, make_api_mock_service):
        make_api_mock_service(_CBOM_SVC_PATH, _CBOM_METHODS)
        payload = {k: v for k, v in VALID_PAYLOAD.items()
                   if k not in ("location", "file_path", "line_no")}
        response = client.post("/cbom-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 422

    def test_invalid_mode_returns_422(self, make_api_mock_service):
        make_api_mock_service(_CBOM_SVC_PATH, _CBOM_METHODS)
        response = client.post("/cbom-remediation/v1/fix?mode=invalid", json=VALID_PAYLOAD)
        assert response.status_code == 422

    def test_service_exception_returns_500(self, mocker):
        mocker.patch(_CBOM_SVC_PATH, side_effect=RuntimeError("boom"))
        response = client.post("/cbom-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 500


class TestCBOMFixRequest:
    def _build(self, **overrides):
        from ai_guardian_remediation.api.cbom_remediation import CBOMFixRequest
        return CBOMFixRequest(**{**VALID_PAYLOAD, **overrides})

    def test_bom_ref_used_as_vulnerability_id(self):
        req = self._build()
        assert req.vulnerability_id == "crypto-asset-bebae1389c260129"

    def test_location_array_resolves_primary_file_and_line(self):
        """Primary file/line come from the first location, even when SSD sent ''/0."""
        req = self._build()
        assert req.file_path == "src/java/org/apache/cassandra/utils/MD5Digest.java"
        assert req.line_no == 49

    def test_all_occurrences_lists_every_site(self):
        req = self._build()
        occ = req.algorithm_context()["all_occurrences"]
        assert "MD5Digest.java:49" in occ
        assert "RandomPartitioner.java:78" in occ

    def test_single_location_still_works(self):
        req = self._build(location=[VALID_PAYLOAD["location"][0]])
        assert req.line_no == 49
        # A single site needs no "all occurrences" line.
        assert req.algorithm_context()["all_occurrences"] is None

    def test_vulnerability_id_derived_when_absent(self):
        req = self._build(vulnerability_id=None)
        assert req.vulnerability_id.startswith("cbom-")

    def test_derived_id_is_stable_across_scans(self):
        """Same finding, different scan_id -> same derived id (scan_id is excluded)."""
        a = self._build(vulnerability_id=None, scan_id="scan-A")
        b = self._build(vulnerability_id=None, scan_id="scan-B")
        assert a.vulnerability_id == b.vulnerability_id

    def test_derived_id_is_stable_across_branch_and_line(self):
        """branch/line_no move across history, so they must NOT affect the derived id."""
        a = self._build(
            vulnerability_id=None, branch="main",
            location=["https://github.com/O/R/blob/main/src/F.java#L68"])
        b = self._build(
            vulnerability_id=None, branch="develop",
            location=["https://github.com/O/R/blob/develop/src/F.java#L112"])
        assert a.vulnerability_id == b.vulnerability_id

    def test_missing_location_and_fileline_raises(self):
        with pytest.raises(Exception):
            self._build(location=None, file_path="", line_no=0)

    @pytest.mark.parametrize("session_id,expected", [("", None), ("abc-123", "abc-123")])
    def test_session_id_normalization(self, session_id, expected):
        req = self._build(session_id=session_id)
        assert req.session_id == expected


class TestLocationParsing:
    """_parse_location must handle the line-anchor format of each git source."""

    @pytest.mark.parametrize("name,url,expected_line", [
        ("github",    "https://github.com/O/R/blob/main/src/a/F.java#L68", 68),
        ("github_bare", "https://github.com/O/R/blob/main/src/a/F.java#68", 68),
        ("bitbucket", "https://bitbucket.org/O/R/src/abc123/src/a/F.java#lines-68", 68),
        ("azure",     "https://dev.azure.com/O/Proj/_git/R?path=/src/a/F.java&version=GBmain&line=68", 68),
    ])
    def test_line_number_parsed_per_scm(self, name, url, expected_line):
        from ai_guardian_remediation.api.cbom_remediation import _parse_location
        _, line = _parse_location(url)
        assert line == expected_line, f"{name}: expected line {expected_line}, got {line}"

    @pytest.mark.parametrize("url", [
        "https://github.com/O/R/blob/main/src/a/F.java#L68",
        "https://bitbucket.org/O/R/src/abc123/src/a/F.java#lines-68",
    ])
    def test_path_parsed_for_url_path_scms(self, url):
        from ai_guardian_remediation.api.cbom_remediation import _parse_location
        path, _ = _parse_location(url)
        assert path == "src/a/F.java"
