"""Canonical false-positive run states — the single source of truth.

Lives in the storage layer (the lowest layer everyone already imports) so the
service, API and DAOs can all share it without a storage -> services import going
the wrong way. The values are what gets written to ``fp_analysis.status``.
"""
from __future__ import annotations

from enum import StrEnum


class RunStatus(StrEnum):
    """Canonical run states for the API, service, and storage layers."""
    CREATED = "created"
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    FAILED = "failed"
    COMPLETED = "completed"

    @classmethod
    def terminal(cls) -> tuple["RunStatus", ...]:
        """States a finished run can be in — used to read only settled runs."""
        return (cls.COMPLETED, cls.FAILED)
