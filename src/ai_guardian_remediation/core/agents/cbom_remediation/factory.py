_cbom_remediators = {"claude_code": "ClaudeCodeCBOMAgent"}


def import_cbom_remediator(provider: str):
    cbom_remediator_class = _cbom_remediators[provider]
    module = __import__(
        f"ai_guardian_remediation.core.agents.cbom_remediation.{provider}.agent",
        fromlist=[cbom_remediator_class],
    )
    cbom_remediator = getattr(module, cbom_remediator_class)
    return cbom_remediator


def get_cbom_agent(
    provider: str,
    clone_path: str,
    repo_url: str,
    branch: str,
    file_path: str,
    line_number: int,
    asset_name: str,
    asset_type: str,
    primitive: str,
    algorithm_context: dict,
    target_algorithm: str,
    remediation_guidance: str,
    scm_secret: str,
):
    cbom_remediator = import_cbom_remediator(provider)
    return cbom_remediator(
        clone_path=clone_path,
        repo_url=repo_url,
        branch=branch,
        file_path=file_path,
        line_number=line_number,
        asset_name=asset_name,
        asset_type=asset_type,
        primitive=primitive,
        algorithm_context=algorithm_context,
        target_algorithm=target_algorithm,
        remediation_guidance=remediation_guidance,
        scm_secret=scm_secret,
    )
