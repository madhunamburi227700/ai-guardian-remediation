_fp_analyzers = {"claude_code": "ClaudeCodeFalsePositiveAgent"}


def import_fp_analyzer(provider: str):
    analyzer_class = _fp_analyzers[provider]
    module = __import__(
        f"ai_guardian_remediation.core.agents.false_positive.{provider}.agent",
        fromlist=[analyzer_class],
    )
    return getattr(module, analyzer_class)


def get_false_positive_agent(provider: str, source_path: str):
    """Build a false-positive analysis agent.

    Args:
        provider: agent backend (e.g. "claude_code").
        source_path: root of the scanned source tree (agent reads code from here).
    """
    analyzer = import_fp_analyzer(provider)
    return analyzer(source_path=source_path)
