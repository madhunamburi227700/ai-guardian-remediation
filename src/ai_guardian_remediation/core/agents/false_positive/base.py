from abc import ABC, abstractmethod
from typing import Any


class FalsePositiveAgent(ABC):
    """Judges whether SAST findings are true or false positives.

    Implementations analyze the actual source code at each finding's location and
    return a verdict per finding: {finding_id, false_positive, reasoning, confidence}.
    Read-only — never modifies source.
    """

    @abstractmethod
    async def analyze_file(
        self, file_path: str, findings: list[dict[str, Any]]
    ) -> list[dict[str, Any]]:
        """Classify all findings reported in a single source file.

        Args:
            file_path: path to the file (relative to the source root).
            findings: findings in that file, each with at least
                {finding_id, rule_name, rule_message, line}.

        Returns:
            One verdict dict per finding:
            {finding_id, false_positive: bool|None, reasoning: str, confidence: str}.
        """
        raise NotImplementedError()


class ScaFalsePositiveAgent(ABC):
    """Judges whether SCA dependency CVEs are true or false positives.

    Implementations read the application's build files and source (read-only) and
    return a verdict per CVE. The SCA counterpart of ``FalsePositiveAgent``: it
    reasons about one *component* (package) and its CVEs at a time, rather than
    one source file and its findings.
    """

    @abstractmethod
    async def analyze_component(
        self,
        component: str,
        installed_version: str | None,
        ecosystem: str | None,
        vulnerabilities: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        """Classify all CVEs reported against a single component.

        Args:
            component: package name (e.g. ``pyjwt``, ``golang.org/x/net``).
            installed_version: the installed version of the component.
            ecosystem: maven/pypi/golang/npm, or None if unknown.
            vulnerabilities: CVEs for this component, each with at least
                {detection_id, vulnerability, title} (+ fixedVersion/severity).

        Returns:
            One verdict dict per CVE, keyed for merge-back:
            {cve, false_positive: bool|None, fp_reason: str|None, fp_confidence,
             fp_reasoning, exploitation_evidence, app_source}.
        """
        raise NotImplementedError()
