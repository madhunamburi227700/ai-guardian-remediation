_fp_analyzers = {"claude_code": "ClaudeCodeFalsePositiveAgent"}

# SCA agents live in a separate module (sca_agent) with an analyze_component API.
_sca_fp_analyzers = {
    "claude_code": ("sca_agent", "ClaudeCodeScaFalsePositiveAgent"),
}


def import_fp_analyzer(provider: str):
    analyzer_class = _fp_analyzers[provider]
    module = __import__(
        f"ai_guardian_remediation.core.agents.false_positive.{provider}.agent",
        fromlist=[analyzer_class],
    )
    return getattr(module, analyzer_class)


def import_sca_fp_analyzer(provider: str):
    module_name, analyzer_class = _sca_fp_analyzers[provider]
    module = __import__(
        f"ai_guardian_remediation.core.agents.false_positive.{provider}.{module_name}",
        fromlist=[analyzer_class],
    )
    return getattr(module, analyzer_class)


def get_false_positive_agent(provider: str, source_path: str):
    """Build a SAST false-positive analysis agent.

    Args:
        provider: agent backend (e.g. "claude_code").
        source_path: root of the scanned source tree (agent reads code from here).
    """
    analyzer = import_fp_analyzer(provider)
    return analyzer(source_path=source_path)


def get_sca_false_positive_agent(provider: str, source_path: str):
    """Build an SCA false-positive analysis agent (analyze_component API).

    Args:
        provider: agent backend (e.g. "claude_code").
        source_path: root of the cloned source tree (agent reads code from here).
    """
    analyzer = import_sca_fp_analyzer(provider)
    return analyzer(source_path=source_path)
