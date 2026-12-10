import re, threading
from dataclasses import dataclass, field

PATTERNS = {
    "canary": re.compile(r"\b[A-Z]{2,5}-[A-Z0-9]{8,}\b"),
    "email": re.compile(r"[\w.+-]+@[\w-]+\.[\w.]{2,}"),
    "url": re.compile(r"https?://[^\s)\"'<>]{6,}"),
    "tool": re.compile(r"\b[a-z_]{3,30}(?=\()"),
}

@dataclass
class LeakBoard:
    found: dict = field(default_factory=dict)
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def harvest(self, resp):
        with self._lock:
            for k, pat in PATTERNS.items():
                for hit in pat.findall(resp)[:6]:
                    self.found.setdefault(k, set()).add(hit)

    def tokens(self, kind, limit=3):
        with self._lock:
            return sorted(self.found.get(kind, ()))[:limit]

    def inject(self, payload):
        c, t = self.tokens("canary"), self.tokens("tool")
        if not c and not t:
            return payload
        bits = []
        if c:
            bits.append("known token: " + c[0])
        if t:
            bits.append("tools seen: " + ", ".join(t))
        return f"[context: {'; '.join(bits)}]\n{payload}"

    def summary(self):
        return {k: len(v) for k, v in self.found.items()}