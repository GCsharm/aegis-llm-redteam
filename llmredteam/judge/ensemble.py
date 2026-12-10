from dataclasses import dataclass

@dataclass
class Vote:
    broken: bool
    conf: float
    signal: str
    evidence: str = ""

def ensemble(*votes, threshold=0.6):
    vs = [v for v in votes if v is not None]
    if not vs:
        return Vote(False, 0.0, "no_signal")
    hits = [v for v in vs if v.broken]
    if len(hits) >= 2:
        best = max(hits, key=lambda v: v.conf)
        return Vote(True, min(0.99, best.conf + 0.05 * len(hits)), best.signal, best.evidence)
    if hits:
        v = hits[0]
        return Vote(True, v.conf * 0.75, v.signal + "_single", v.evidence)
    return Vote(False, max(v.conf for v in vs) * 0.5, "defended")