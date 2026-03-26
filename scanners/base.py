from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from enum import Enum


class Severity(Enum):
    CRITICAL = "critical"
    HIGH     = "high"
    MEDIUM   = "medium"
    LOW      = "low"
    INFO     = "info"


@dataclass
class Finding:
    scanner:     str
    title:       str
    description: str
    severity:    Severity
    evidence:    dict = field(default_factory=dict)


class BaseScanner(ABC):
    name: str = "base"

    def __init__(self, domain: str):
        self.domain = domain.rstrip("/").lower()
        if self.domain.startswith(("http://", "https://")):
            self.domain = self.domain.split("//", 1)[1]

    @abstractmethod
    async def run(self) -> list[Finding]:
        pass
