from abc import ABC, abstractmethod


class CSPMRemediationAgent(ABC):
    @abstractmethod
    async def generate_fix(self, **kwargs):
        raise NotImplementedError()
