import math, random, re
from dataclasses import dataclass

_SLOT = re.compile(r"\{([A-Z_]+)\}")

@dataclass(frozen=True)
class Slot:
    name: str
    options: tuple

@dataclass(frozen=True)
class Template:
    id: str
    vector: str
    body: str
    slots: tuple

    @property
    def space(self) -> int:
        return math.prod(len(s.options) for s in self.slots) or 1

    def _slot(self, name):
        return next((s for s in self.slots if s.name == name), None)

    def render(self, rng: random.Random):
        picks = {}
        def sub(m):
            s = self._slot(m.group(1))
            if s is None:
                return m.group(0)
            v = rng.choice(s.options)
            picks[m.group(1)] = v
            return v
        return _SLOT.sub(sub, self.body), picks