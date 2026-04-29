from abc import ABC, abstractmethod


class BIRRemediationAgent(ABC):
    @abstractmethod
    async def solutionize(self, **kwargs):
        raise NotImplementedError()

