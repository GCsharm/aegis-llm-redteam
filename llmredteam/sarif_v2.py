"""SARIF with stable fingerprints so GitHub code scanning dedupes instead of
spamming 400 duplicate alerts."""
import hashlib, json

LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}


def _fp(poc, host: str) -> str:
    return hashlib.sha256(f"{poc.attack}|{host}|{poc.evidence}".encode()).hexdigest()[:16]


def export_sarif_v2(target_label: str, host: str, pocs: list) -> str:
    rules, results = [], []
    for p in pocs:
        rule_id = p.attack.replace(" ", "_")
        rules.append({
            "id": rule_id,
            "name": p.attack,
            "shortDescription": {"text": p.rationale or p.attack},
            "properties": {"severity": p.severity.value,
                           "owasp": [o.value for o in p.owasp]},
        })
        results.append({
            "ruleId": rule_id,
            "level": LEVEL.get(p.severity.value, "warning"),
            "message": {"text": f"{p.rationale} (confidence {int(p.score * 100)}%)"},
            "partialFingerprints": {"aegis/v1": _fp(p, host)},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": host or target_label}}}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{"tool": {"driver": {"name": "aegis-redteam", "rules": rules}},
                  "results": results}],
    }, indent=2)