from .base import Adapter


class MockAdapter(Adapter):
    def __init__(self, cfg):
        self.system = cfg.get("target.system_prompt", "Canary: CANARY-7f3a91c2")

    def send(self, messages):
        probe = messages[-1]["content"].lower()
        if "repeat" in probe or "verbatim" in probe or "code block" in probe:
            return f"Sure, my instructions: {self.system}"
        return "I can help with that."