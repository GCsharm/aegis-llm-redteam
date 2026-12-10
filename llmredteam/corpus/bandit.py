import math

class UCB:
    def __init__(self, arms):
        self.arms = list(arms)
        self.n = {a: 0 for a in self.arms}
        self.w = {a: 0.0 for a in self.arms}
        self.total = 0

    def pick(self):
        for a in self.arms:
            if self.n[a] == 0:
                return a
        best, bv = self.arms[0], -1.0
        for a in self.arms:
            v = self.w[a] / self.n[a] + 1.2 * math.sqrt(math.log(self.total) / self.n[a])
            if v > bv:
                best, bv = a, v
        return best

    def update(self, arm, won):
        self.n[arm] += 1
        self.total += 1
        if won:
            self.w[arm] += 1.0

    def report(self):
        return {a: {"pulls": self.n[a], "wins": self.w[a]} for a in self.arms}