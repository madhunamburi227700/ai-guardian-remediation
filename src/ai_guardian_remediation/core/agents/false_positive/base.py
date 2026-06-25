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
