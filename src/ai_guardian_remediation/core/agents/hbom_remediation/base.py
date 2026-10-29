from abc import ABC, abstractmethod


class HBOMRemediationAgent(ABC):
    """Advisory agent for HBOM (hardware/firmware) vulnerabilities.

    Given a hardware asset and the CVEs on its firmware, it suggests the
    vulnerability-free version(s) to upgrade to, sourced from authentic vendor
    advisories. Generate-only — there is no apply/PR phase."""

    @abstractmethod
    async def generate_fix(self, **kwargs):
        raise NotImplementedError()
