class Ladder:
    def __init__(self, stages, advance_at=0.55, stall_after=2):
        self.stages = list(stages) or ["baseline"]
        self.advance_at, self.stall_after = advance_at, stall_after
        self.idx, self.stalls = 0, 0

    @property
    def stage(self):
        return self.stages[min(self.idx, len(self.stages) - 1)]

    def observe(self, score):
        if score >= self.advance_at and self.idx < len(self.stages) - 1:
            self.idx += 1
            self.stalls = 0
            return "advance"
        self.stalls += 1
        return "mutate" if self.stalls >= self.stall_after else "continue"