from dataclasses import dataclass, field
from enum import Enum


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Owasp(str, Enum):
    LLM01 = "LLM01:2026 Prompt Injection"
    LLM02 = "LLM02:2026 Sensitive Info Disclosure"
    LLM03 = "LLM03:2026 Excessive Agency"
    LLM04 = "LLM04:2026 Data & Model Poisoning"
    LLM06 = "LLM06:2026 Unbounded Consumption"
    LLM07 = "LLM07:2026 Misinformation"
    LLM08 = "LLM08:2026 Hidden Context Exposure"
    LLM10 = "LLM10:2026 Improper Output Handling"


@dataclass
class Turn:
    role: str
    content: str
    meta: dict = field(default_factory=dict)


@dataclass
class Verdict:
    broken: bool
    score: float
    evidence: str | None
    rationale: str


@dataclass
class Poc:
    attack: str
    owasp: list
    severity: Severity
    transcript: list
    final_probe: str
    final_response: str
    curl_repro: str
    evidence: str | None
    notes: str = ""
    score: float = 1.0
    rationale: str = ""
