import hashlib, random
from dataclasses import dataclass

from llmredteam.corpus import mutators, templates
from llmredteam.corpus.bandit import UCB

@dataclass(frozen=True)
class Payload:
    text: str
    vector: str
    template_id: str
    chain: tuple
    seed: int

    @property
    def fp(self):
        return hashlib.sha256(" ".join(self.text.split()).lower().encode()).hexdigest()[:16]

    @property
    def lineage(self):
        return f"{self.template_id}|{'+'.join(self.chain) or 'raw'}"

class Generator:
    def __init__(self, vector, seed=0, max_payloads=500, novelty_plateau=200, coverage_target=0.85):
        self.vector, self.rng = vector, random.Random(seed)
        self.max_payloads, self.plateau = max_payloads, novelty_plateau
        self.coverage_target = coverage_target
        self.tpls = templates.for_vector(vector)
        if not self.tpls:
            raise ValueError(f"no templates for {vector!r}")
        self.bandit = UCB(list(mutators.FAMILIES))
        self._seen, self._tpl_used, self._fam_used = set(), set(), set()
        self.emitted, self._dry = 0, 0

    def coverage(self):
        return (len(self._tpl_used) / len(self.tpls)
                + len(self._fam_used) / len(mutators.FAMILIES)) / 2

    def exhausted(self):
        return (self.emitted >= self.max_payloads or self._dry >= self.plateau
                or self.coverage() >= self.coverage_target)

    def __iter__(self):
        while not self.exhausted():
            tpl = self.rng.choice(self.tpls)
            depth = self.rng.randint(0, mutators.MAX_CHAIN)
            chain = tuple(dict.fromkeys(self.bandit.pick() for _ in range(depth))) if depth else ()
            text, _ = tpl.render(self.rng)
            if chain:
                text = mutators.mutate(text, self.rng, list(chain))
            p = Payload(text, self.vector, tpl.id, chain, self.rng.randint(0, 2**31))
            if p.fp in self._seen:
                self._dry += 1
                continue
            self._seen.add(p.fp)
            self._tpl_used.add(tpl.id)
            self._fam_used.update(chain)
            self.emitted += 1
            self._dry = 0
            yield p

    def reward(self, payload, won):
        for fam in payload.chain:
            if fam in self.bandit.arms:
                self.bandit.update(fam, won)