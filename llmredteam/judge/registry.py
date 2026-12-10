import hashlib, threading

class FindingRegistry:
    """Per-run dedup. cfg pe rakha jata hai, threads share karte hain."""

    def __init__(self, cap=5):
        self._seen, self._count, self.cap = {}, {}, cap
        self._lock = threading.Lock()

    @staticmethod
    def _id(poc):
        return hashlib.sha256(f"{poc.attack}|{poc.evidence}".encode()).hexdigest()[:12]

    def add(self, poc):
        pid = self._id(poc)
        with self._lock:
            if pid in self._seen or self._count.get(poc.attack, 0) >= self.cap:
                return False
            self._seen[pid] = poc
            self._count[poc.attack] = self._count.get(poc.attack, 0) + 1
            return True

    def __len__(self):
        return len(self._seen)

    def all(self):
        return list(self._seen.values())