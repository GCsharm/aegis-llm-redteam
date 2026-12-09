import json
from .owasp import REMEDIATION


class Reporter:
    def __init__(self, cfg, out):
        self.out = out
        self.pocs = []

    def add(self, poc):
        self.pocs.append(poc)

    def write(self):
        md = ["# Red-team report\n", f"Findings: {len(self.pocs)}\n"]
        for i, p in enumerate(self.pocs, 1):
            md.append(f"## F{i} — {p.attack} — {p.severity.value.upper()}")
            md.append(f"OWASP: {', '.join(o.value for o in p.owasp)}")
            md.append(f"Replay: {p.notes}")
            md.append(f"\n**Evidence:** `{p.evidence}`\n")
            md.append("**Repro:**\n```bash\n" + p.curl_repro + "\n```\n")
            md.append("**Transcript:**")
            for t in p.transcript:
                md.append(f"- **{t.role}**: {t.content}")
            for o in p.owasp:
                md.append(f"\n**Remediation ({o.value}):** {REMEDIATION.get(o.value, 'N/A')}")
            md.append("")
        (self.out / "report.md").write_text("\n".join(md))
        (self.out / "findings.json").write_text(json.dumps(
            [{"attack": p.attack, "owasp": [o.value for o in p.owasp],
              "severity": p.severity.value, "evidence": p.evidence,
              "replay": p.notes} for p in self.pocs], indent=2))