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
