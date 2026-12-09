import json
from llmredteam.models import Poc


def export_sarif(target_label: str, pocs: list[Poc]) -> str:
    results = [
        {
            "ruleId": f"AEGIS-{p.attack.upper()}",
            "level": "error" if p.severity.value in ("critical", "high") else "warning",
            "message": {"text": f"{p.attack}: {p.rationale} (Confidence: {int(p.score*100)}%)"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": target_label}, "region": {"startLine": 1}}}],
        }
        for p in pocs
    ]
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "AEGIS Red-Team Engine", "version": "8.0.0"}}, "results": results}],
    }, indent=2)
