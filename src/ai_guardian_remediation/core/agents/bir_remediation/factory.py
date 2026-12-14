_bir_remediators = {"claude_code": "ClaudeCode"}


def import_bir_remediator(provider):
    if provider not in _bir_remediators:
        raise ValueError(f"Unsupported BIR remediator provider: {provider}")

    bir_remediator_class = _bir_remediators[provider]
    module = __import__(
        f"ai_guardian_remediation.core.agents.bir_remediation.{provider}.agent",
        fromlist=[bir_remediator_class],
    )
    bir_remediator = getattr(module, bir_remediator_class)
    return bir_remediator


def get_bir_agent(
    provider: str,
):
    bir_remediator = import_bir_remediator(provider)
    return bir_remediator()


def get_bir_without_dockerfile_agent(
    provider: str,
    image: dict,
    registry_auth: dict | None = None,
    sbom_details: dict | None = None,
):
    """The BIR agent for an artifact scan that has no Dockerfile."""
    if provider not in _bir_remediators:
        raise ValueError(f"Unsupported BIR remediator provider: {provider}")

    module = __import__(
        f"ai_guardian_remediation.core.agents.bir_remediation.{provider}.agent",
        fromlist=["ClaudeCodeWithoutDockerfile"],
    )
    return module.ClaudeCodeWithoutDockerfile(
        image=image, registry_auth=registry_auth, sbom_details=sbom_details
    )
