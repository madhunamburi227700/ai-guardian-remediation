_hbom_remediators = {"claude_code": "ClaudeCodeHBOMAgent"}


def import_hbom_remediator(provider: str):
    try:
        hbom_remediator_class = _hbom_remediators[provider]
    except KeyError as exc:
        raise ValueError(f"Unsupported HBOM remediation provider: {provider}") from exc
    module = __import__(
        f"ai_guardian_remediation.core.agents.hbom_remediation.{provider}.agent",
        fromlist=[hbom_remediator_class],
    )
    return getattr(module, hbom_remediator_class)


def get_hbom_agent(
    provider: str,
    asset_name: str,
    device_description: str,
    manufacturer: str,
    component: str,
    component_version: str,
    serial_number: str,
    vulnerabilities: list[dict],
    asset_information: dict = None,
    component_tree=None,
):
    hbom_remediator = import_hbom_remediator(provider)
    return hbom_remediator(
        asset_name=asset_name,
        device_description=device_description,
        manufacturer=manufacturer,
        component=component,
        component_version=component_version,
        serial_number=serial_number,
        asset_information=asset_information,
        component_tree=component_tree,
        vulnerabilities=vulnerabilities,
    )
