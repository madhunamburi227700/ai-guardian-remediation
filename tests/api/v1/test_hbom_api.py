"""Tests for ai_guardian_remediation.api.v1.hbom_remediation"""
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from ai_guardian_remediation.api.v1 import hbom_remediation

test_app = FastAPI()
test_app.include_router(hbom_remediation.router)
client = TestClient(test_app)


# A Cisco switch asset with two firmware CVEs — the shape SSD forwards from the
# HBOM report's `asset` + `vulnerabilities` blocks (camelCase, no vulnerability_id).
VALID_PAYLOAD = {
    "message_type": "start_generate",
    "team_id": "team-001",
    "scan_id": "scan-001",
    "project_id": "project-001",
    "project_name": "network-fleet",
    "scan_type": "HBOM",
    "asset_name": "C9300-48P",
    "device_description": "Cisco Catalyst 9300-48P",
    "manufacturer": "Cisco Systems, Inc.",
    "component": "Cisco IOS XE 17.6.4",
    "component_version": "17.6.4",
    "serial_number": "FOC2447L0AB",
    "severity": "HIGH",
    "vulnerabilities": [
        {
            "cveId": "CVE-2024-20001",
            "severity": "HIGH",
            "cvssScore": 8.6,
            "component": "Cisco IOS XE 17.6.4",
            "affectedVersion": "17.6.4",
            "state": "Exploitable",
            "source": "NVD",
            "sourceUrl": "https://nvd.nist.gov/vuln/detail/CVE-2024-20001",
        },
        {
            "cveId": "CVE-2024-20002",
            "severity": "CRITICAL",
            "cvssScore": 9.8,
            "component": "Cisco IOS XE 17.6.4",
            "affectedVersion": "17.6.4",
        },
    ],
}


_HBOM_SVC_PATH = "ai_guardian_remediation.api.v1.hbom_remediation.HBOMRemediationService"
_HBOM_METHODS = ["generate_fix"]


class TestHBOMFixEndpoint:
    def test_generate_mode_returns_200(self, make_api_mock_service):
        make_api_mock_service(_HBOM_SVC_PATH, _HBOM_METHODS)
        response = client.post("/hbom-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 200

    def test_followup_message_type_returns_200(self, make_api_mock_service):
        make_api_mock_service(_HBOM_SVC_PATH, _HBOM_METHODS)
        payload = {**VALID_PAYLOAD, "message_type": "followup",
                   "user_message": "what about 17.9 train?", "session_id": "sess-1"}
        response = client.post("/hbom-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 200

    def test_apply_mode_rejected_422(self, make_api_mock_service):
        """HBOM is advisory-only: there is no apply mode, so ?mode=apply is invalid."""
        make_api_mock_service(_HBOM_SVC_PATH, _HBOM_METHODS)
        response = client.post("/hbom-remediation/v1/fix?mode=apply", json=VALID_PAYLOAD)
        assert response.status_code == 422

    def test_invalid_mode_returns_422(self, make_api_mock_service):
        make_api_mock_service(_HBOM_SVC_PATH, _HBOM_METHODS)
        response = client.post("/hbom-remediation/v1/fix?mode=invalid", json=VALID_PAYLOAD)
        assert response.status_code == 422

    def test_missing_asset_name_returns_422(self, make_api_mock_service):
        make_api_mock_service(_HBOM_SVC_PATH, _HBOM_METHODS)
        payload = {k: v for k, v in VALID_PAYLOAD.items() if k != "asset_name"}
        response = client.post("/hbom-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 422

    def test_service_exception_returns_500(self, mocker):
        mocker.patch(_HBOM_SVC_PATH, side_effect=RuntimeError("boom"))
        response = client.post("/hbom-remediation/v1/fix?mode=generate", json=VALID_PAYLOAD)
        assert response.status_code == 500


class TestHBOMFixRequest:
    def _build(self, **overrides):
        from ai_guardian_remediation.api.v1.hbom_remediation import HBOMFixRequest
        return HBOMFixRequest(**{**VALID_PAYLOAD, **overrides})

    def test_vulnerability_id_derived_when_absent(self):
        req = self._build()
        assert req.vulnerability_id.startswith("hbom-")

    def test_explicit_vulnerability_id_is_kept(self):
        req = self._build(vulnerability_id="hbom-supplied-id")
        assert req.vulnerability_id == "hbom-supplied-id"

    def test_derived_id_stable_across_scans_and_firmware(self):
        """Same physical device, different scan_id and a bumped firmware version ->
        same derived id (both are deliberately excluded from the key)."""
        a = self._build(vulnerability_id=None, scan_id="scan-A", component_version="17.6.4")
        b = self._build(vulnerability_id=None, scan_id="scan-B", component_version="17.9.4a")
        assert a.vulnerability_id == b.vulnerability_id

    def test_derived_id_differs_per_device(self):
        a = self._build(vulnerability_id=None, serial_number="FOC2447L0AB")
        b = self._build(vulnerability_id=None, serial_number="FOC9999ZZZZ")
        assert a.vulnerability_id != b.vulnerability_id

    def test_derived_id_differs_per_component(self):
        """Remediation unit is per firmware component: two components on the same
        device must land in distinct history rows (distinct derived ids)."""
        a = self._build(vulnerability_id=None, component="Cisco IOS XE 17.6.4")
        b = self._build(vulnerability_id=None, component="Cisco ROMMON")
        assert a.vulnerability_id != b.vulnerability_id

    def test_camel_case_vulnerabilities_normalized(self):
        """SSD sends cveId/affectedVersion/cvssScore; the service layer gets snake_case."""
        req = self._build()
        dicts = req.vulnerability_dicts()
        assert dicts[0]["cve_id"] == "CVE-2024-20001"
        assert dicts[0]["affected_version"] == "17.6.4"
        assert dicts[0]["cvss_score"] == 8.6
        # camelCase keys must not leak through.
        assert "cveId" not in dicts[0]

    def test_snake_case_vulnerabilities_also_accepted(self):
        req = self._build(vulnerabilities=[
            {"cve_id": "CVE-2024-30000", "affected_version": "17.6.4", "cvss_score": 7.5},
        ])
        dicts = req.vulnerability_dicts()
        assert dicts[0]["cve_id"] == "CVE-2024-30000"
        assert dicts[0]["cvss_score"] == 7.5

    def test_empty_vulnerabilities_allowed(self):
        req = self._build(vulnerabilities=[])
        assert req.vulnerability_dicts() == []

    @pytest.mark.parametrize("session_id,expected", [("", None), ("abc-123", "abc-123")])
    def test_session_id_normalization(self, session_id, expected):
        req = self._build(session_id=session_id)
        assert req.session_id == expected

    def test_config_fields_accepted(self):
        """configId/configName (HBOM scan config) are carried for UI navigation."""
        req = self._build(config_id="0x8c35", config_name="hbom-dev")
        assert req.config_id == "0x8c35"
        assert req.config_name == "hbom-dev"

    def test_config_fields_optional(self):
        req = self._build()
        assert req.config_id is None
        assert req.config_name is None

    def test_project_fields_optional(self):
        """HBOM devices aren't tied to a source project; projectId/projectName may be omitted."""
        payload = {k: v for k, v in VALID_PAYLOAD.items()
                   if k not in ("project_id", "project_name")}
        from ai_guardian_remediation.api.v1.hbom_remediation import HBOMFixRequest
        req = HBOMFixRequest(**payload)
        assert req.project_id is None
        assert req.project_name is None
        assert req.vulnerability_id.startswith("hbom-")

    def test_endpoint_200_without_project(self, make_api_mock_service):
        make_api_mock_service(_HBOM_SVC_PATH, _HBOM_METHODS)
        payload = {k: v for k, v in VALID_PAYLOAD.items()
                   if k not in ("project_id", "project_name")}
        response = client.post("/hbom-remediation/v1/fix?mode=generate", json=payload)
        assert response.status_code == 200


# The four-block payload the UI sends for component-wise remediation:
# asset + assetInformation + componentTree + vulnerabilities (no flattened fields).
BLOCK_PAYLOAD = {
    "message_type": "start_generate",
    "team_id": "team-001",
    "scan_id": "scan-001",
    "project_id": "project-001",
    "project_name": "network-fleet",
    "scan_type": "HBOM",
    "asset": {
        "name": "C9300-48P",
        "description": "Cisco Catalyst 9300-48P",
        "manufacturer": "Cisco Systems, Inc.",
        "serialNumber": "FOC2447L0AB",
        "firmwareVersion": "17.6.4",
    },
    "assetInformation": {
        "productVersion": "V03",
        "componentType": "Chassis",
        "ipAddress": "127.0.0.11",
        "manufacturerLocation": "San Jose, CA, US",
        "countryOfOrigin": "US",
    },
    "componentTree": [
        {
            "name": "C9300-48P", "componentType": "Chassis", "version": "FOC2447L0AB",
            "vulnerability": {"total": 38},
            "children": [
                {"name": "Cisco IOS XE", "componentType": "Firmware", "version": "17.6.4",
                 "vulnerability": {"total": 20}},
            ],
        },
    ],
    "vulnerabilities": [
        {"cveId": "CVE-2024-20001", "severity": "HIGH", "cvssScore": 8.6,
         "component": "Cisco IOS XE 17.6.4", "affectedVersion": "17.6.4"},
    ],
}


class TestHBOMBlockPayload:
    def _build(self, **overrides):
        from ai_guardian_remediation.api.v1.hbom_remediation import HBOMFixRequest
        return HBOMFixRequest(**{**BLOCK_PAYLOAD, **overrides})

    def test_identity_derived_from_asset_block(self):
        req = self._build()
        assert req.asset_name == "C9300-48P"
        assert req.device_description == "Cisco Catalyst 9300-48P"
        assert req.manufacturer == "Cisco Systems, Inc."
        assert req.serial_number == "FOC2447L0AB"
        assert req.component_version == "17.6.4"

    def test_component_derived_from_cve_component(self):
        """The component under remediation is identified by the CVEs' shared component."""
        req = self._build()
        assert req.component == "Cisco IOS XE 17.6.4"

    def test_vulnerability_id_derived_from_blocks(self):
        req = self._build()
        assert req.vulnerability_id.startswith("hbom-")

    def test_asset_information_and_tree_passed_through(self):
        req = self._build()
        assert req.asset_information["ipAddress"] == "127.0.0.11"
        assert isinstance(req.component_tree, list)

    def test_camel_case_block_names_accepted(self):
        """assetInformation/componentTree (camelCase) map to the snake_case fields."""
        req = self._build()
        assert req.asset_information is not None
        assert req.component_tree is not None

    def test_missing_asset_name_everywhere_raises(self):
        """No asset block and no flattened asset_name -> cannot identify the device."""
        with pytest.raises(Exception):
            self._build(asset=None)

    def test_no_serial_falls_back_to_ip_for_uniqueness(self):
        """Without a serial, two same-model devices must not collide — the IP
        (from assetInformation) disambiguates them."""
        asset_no_serial = {k: v for k, v in BLOCK_PAYLOAD["asset"].items() if k != "serialNumber"}
        a = self._build(vulnerability_id=None, asset=asset_no_serial,
                         asset_information={"ipAddress": "10.0.0.11"})
        b = self._build(vulnerability_id=None, asset=asset_no_serial,
                         asset_information={"ipAddress": "10.0.0.22"})
        assert a.vulnerability_id != b.vulnerability_id

    def test_no_serial_same_ip_same_id(self):
        """Same device (same IP) with no serial still maps to one stable history row."""
        asset_no_serial = {k: v for k, v in BLOCK_PAYLOAD["asset"].items() if k != "serialNumber"}
        a = self._build(vulnerability_id=None, asset=asset_no_serial, scan_id="s-1",
                         asset_information={"ipAddress": "10.0.0.11"})
        b = self._build(vulnerability_id=None, asset=asset_no_serial, scan_id="s-2",
                         asset_information={"ipAddress": "10.0.0.11"})
        assert a.vulnerability_id == b.vulnerability_id

    def test_generate_endpoint_accepts_block_payload(self, make_api_mock_service):
        make_api_mock_service(_HBOM_SVC_PATH, _HBOM_METHODS)
        response = client.post("/hbom-remediation/v1/fix?mode=generate", json=BLOCK_PAYLOAD)
        assert response.status_code == 200
