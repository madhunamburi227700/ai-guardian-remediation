from abc import ABC, abstractmethod


class CBOMRemediationAgent(ABC):
    @abstractmethod
    async def generate_fix(self, **kwargs):
        raise NotImplementedError()
