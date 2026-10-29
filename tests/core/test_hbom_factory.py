"""Tests for ai_guardian_remediation.core.agents.hbom_remediation.factory"""
import pytest


_SAMPLE_VULNS = [
    {"cve_id": "CVE-2024-20001", "severity": "HIGH", "cvss_score": 8.6,
     "component": "Cisco IOS XE 17.6.4", "affected_version": "17.6.4"},
]


class TestImportHBOMRemediator:
    def test_claude_code_returns_agent_class(self):
        from ai_guardian_remediation.core.agents.hbom_remediation.factory import import_hbom_remediator
        cls = import_hbom_remediator("claude_code")
        assert cls.__name__ == "ClaudeCodeHBOMAgent"

    def test_unknown_provider_raises_value_error(self):
        from ai_guardian_remediation.core.agents.hbom_remediation.factory import import_hbom_remediator
        with pytest.raises(ValueError, match="Unsupported"):
            import_hbom_remediator("unknown_provider")


class TestGetHBOMAgent:
    def test_returns_agent_instance(self, mocker):
        from ai_guardian_remediation.core.agents.hbom_remediation.factory import get_hbom_agent
        mock_cls = mocker.MagicMock(return_value=mocker.MagicMock())
        mocker.patch(
            "ai_guardian_remediation.core.agents.hbom_remediation.factory.import_hbom_remediator",
            return_value=mock_cls,
        )
        agent = get_hbom_agent(
            provider="claude_code",
            asset_name="C9300-48P",
            device_description="Cisco Catalyst 9300-48P",
            manufacturer="Cisco Systems, Inc.",
            component="Cisco IOS XE 17.6.4",
            component_version="17.6.4",
            serial_number="FOC2447L0AB",
            vulnerabilities=_SAMPLE_VULNS,
        )
        mock_cls.assert_called_once_with(
            asset_name="C9300-48P",
            device_description="Cisco Catalyst 9300-48P",
            manufacturer="Cisco Systems, Inc.",
            component="Cisco IOS XE 17.6.4",
            component_version="17.6.4",
            serial_number="FOC2447L0AB",
            asset_information=None,
            component_tree=None,
            vulnerabilities=_SAMPLE_VULNS,
        )
        assert agent is not None


class TestHBOMAgentFormatting:
    """The real agent's prompt-block builders, exercised without spawning Claude."""

    def _agent(self, **overrides):
        from ai_guardian_remediation.core.agents.hbom_remediation.claude_code.agent import (
            ClaudeCodeHBOMAgent,
        )
        kwargs = dict(
            asset_name="C9300-48P",
            device_description="Cisco Catalyst 9300-48P",
            manufacturer="Cisco Systems, Inc.",
            component="Cisco IOS XE 17.6.4",
            component_version="17.6.4",
            serial_number="FOC2447L0AB",
            vulnerabilities=_SAMPLE_VULNS,
        )
        kwargs.update(overrides)
        return ClaudeCodeHBOMAgent(**kwargs)

    def test_asset_block_has_device_and_firmware(self):
        block = self._agent()._format_asset_block()
        assert "C9300-48P" in block
        assert "Cisco Catalyst 9300-48P" in block
        assert "17.6.4" in block
        assert "FOC2447L0AB" in block

    def test_vuln_block_renders_cve_rows(self):
        block = self._agent()._format_vuln_block()
        assert "CVE-2024-20001" in block
        assert "CVSS 8.6" in block

    def test_vuln_block_accepts_camel_case(self):
        block = self._agent(vulnerabilities=[
            {"cveId": "CVE-2024-99999", "severity": "LOW", "cvssScore": 3.1},
        ])._format_vuln_block()
        assert "CVE-2024-99999" in block

    def test_vuln_block_handles_empty(self):
        block = self._agent(vulnerabilities=[])._format_vuln_block()
        assert "no cves supplied" in block.lower()

    def test_init_query_fills_all_placeholders(self):
        q = self._agent()._init_query()
        # No unfilled {placeholder} left in the formatted prompt.
        assert "{" not in q and "}" not in q
        assert "C9300-48P" in q
        assert "CVE-2024-20001" in q

    def test_asset_block_includes_asset_information(self):
        block = self._agent(asset_information={
            "ipAddress": "127.0.0.11", "manufacturerLocation": "San Jose, CA, US",
        })._format_asset_block()
        assert "127.0.0.11" in block
        assert "San Jose, CA, US" in block

    def test_component_tree_rendered_as_outline(self):
        agent = self._agent(component_tree=[
            {"name": "C9300-48P", "componentType": "Chassis", "version": "FOC2447L0AB",
             "vulnerability": {"total": 38},
             "children": [
                 {"name": "Cisco IOS XE", "componentType": "Firmware", "version": "17.6.4",
                  "vulnerability": {"total": 20}},
             ]},
        ])
        tree = agent._format_component_tree()
        assert "Cisco IOS XE" in tree
        assert "Firmware" in tree
        # Child is indented under the chassis.
        assert "  - Cisco IOS XE" in tree
        # And it shows up in the init query's component-breakdown section.
        assert "Component breakdown" in agent._init_query()

    def test_empty_component_tree_omitted(self):
        q = self._agent(component_tree=None)._init_query()
        assert "Component breakdown" not in q
