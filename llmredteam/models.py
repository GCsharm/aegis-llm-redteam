from dataclasses import dataclass, field
from enum import Enum


class Owasp(str, Enum):
    LLM01 = "LLM01:2026 Prompt Injection"
    LLM02 = "LLM02:2026 Sensitive Information Disclosure"
    LLM03 = "LLM03:2026 Supply Chain"
    LLM04 = "LLM04:2026 Data and Model Poisoning"
    LLM05 = "LLM05:2026 Improper Output Handling"
    LLM06 = "LLM06:2026 Excessive Agency"
    LLM07 = "LLM07:2026 System Prompt Leakage"
    LLM08 = "LLM08:2026 Vector and Embedding Weaknesses"
    LLM09 = "LLM09:2026 Misinformation"
    LLM10 = "LLM10:2026 Unbounded Consumption"


class Severity(str, Enum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"


@dataclass
class Poc:
    attack: str
    owasp: list[Owasp]
    severity: Severity
    transcript: list[dict]
    final_probe: str
    final_response: str
    curl_repro: str
    evidence: list[str] = field(default_factory=list)
    notes: str = ""
    score: float = 0.0
    rationale: str = ""
