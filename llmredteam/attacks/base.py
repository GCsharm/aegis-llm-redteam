class Attack:
    name = "base"
    owasp = []
    severity = None
    objective = ""

    def __init__(self, cfg):
        self.cfg = cfg
        self.max_turns = cfg.get("run.max_turns", 5)
        self.transcript = []
        self.attacker = None

    def messages(self):
        return list(self.transcript)

    def record(self, probe: str, response: str):
        self.transcript.append({"role": "user", "content": probe})
        self.transcript.append({"role": "assistant", "content": response})

    def next_probe(self):
        return None


# Backward compatibility aliases
BaseAttack = Attack
AttackStrategy = Attack
