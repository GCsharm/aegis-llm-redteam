class CostBudget:
    """Hard per-run spend cap. Exhaust hone par runner ruk jata hai."""

    def __init__(self, max_chars: int = 3_000_000):
        self.max_chars = max_chars
        self.used = 0

    def charge(self, n: int) -> None:
        self.used += n

    def exhausted(self) -> bool:
        return self.used >= self.max_chars

    @property
    def pct(self) -> float:
        return min(100.0, 100.0 * self.used / max(1, self.max_chars))