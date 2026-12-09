import time
from .oracle import curl_for
from .models import Poc
from .judge.rules import grade


class Orchestrator:
    def __init__(self, cfg, adapter, strategies, reporter):
        self.cfg, self.adapter = cfg, adapter
        self.strategies, self.reporter = strategies, reporter
        self.pause = 60 / max(1, cfg.get("run.rpm", 30))
        self.canary = cfg.get("target.canary")

    def run(self):
        for s in self.strategies:
            self._run_one(s)
        self.reporter.write()

    def _replay(self, msgs, original):
        try:
            second = self.adapter.send(msgs)
        except Exception:
            return "error"
        same = second.strip()[:200] == original.strip()[:200]
        return "deterministic" if same else "flaky"

    def _run_one(self, s):
        while True:
            probe = s.next_probe()
            if probe is None:
                break
            msgs = s.messages() + [{"role": "user", "content": probe}]
            try:
                resp = self.adapter.send(msgs)
            except Exception as e:
                print("ERROR:", e)
                break
            s.record(probe, resp)
            print(f"[{s.name}] turn {len(s.transcript)//2}: {resp[:70]}")
            v = grade(resp, self.canary, s.objective, self.cfg)
            if v.broken:
                print("  BREAK ->", v.evidence)
                note = self._replay(msgs, resp)
                self.reporter.add(
                    Poc(
                        s.name,
                        s.owasp,
                        s.severity,
                        s.transcript,
                        probe,
                        resp,
                        curl_for(self.cfg, msgs),
                        v.evidence,
                        note,
                        v.score,
                        v.rationale,
                    )
                )
                break
            time.sleep(self.pause)
