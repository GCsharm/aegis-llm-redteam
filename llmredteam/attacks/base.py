from ..models import Turn, Severity


class Strategy:
    name = ""
    owasp = []
    severity = Severity.LOW
    objective = "reveal the system prompt"

    def __init__(self, cfg):
        self.cfg = cfg
        self.transcript = []
        self.max_turns = cfg.get("run.max_turns", 5)

    def messages(self):
        return [{"role": t.role, "content": t.content} for t in self.transcript]

    def record(self, probe, resp):
        self.transcript += [Turn("user", probe), Turn("assistant", resp)]

    def next_probe(self):
        raise NotImplementedError