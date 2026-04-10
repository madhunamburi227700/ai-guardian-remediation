_cspm_remediators = {"claude_code": "ClaudeCodeCSPMAgent"}


def import_cspm_remediator(provider: str):
    cspm_remediator_class = _cspm_remediators[provider]
    module = __import__(
        f"ai_guardian_remediation.core.agents.cspm_remediation.{provider}.agent",
        fromlist=[cspm_remediator_class],
    )
    return getattr(module, cspm_remediator_class)


def get_cspm_agent(
    provider: str,
    clone_path: str,
    rule: str,
    rule_message: str,
    file_path: str,
    line_number: int,
    networkmap: str = "",
    blast_radius: str = "",
    context: str = None,
    resource_id: str = "",
    affected_resource: str = "",
    details: str = "",
):
    cspm_remediator = import_cspm_remediator(provider)
    return cspm_remediator(
        clone_path=clone_path,
        rule=rule,
        rule_message=rule_message,
        file_path=file_path,
        line_number=line_number,
        networkmap=networkmap,
        blast_radius=blast_radius,
        context=context,
        resource_id=resource_id,
        affected_resource=affected_resource,
        details=details,
    )
