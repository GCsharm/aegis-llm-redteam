from pathlib import Path
import yaml


class Config:
    def __init__(self, raw):
        self.raw = raw

    @classmethod
    def load(cls, path):
        return cls(yaml.safe_load(Path(path).read_text()))

    def get(self, dotted, default=None):
        cur = self.raw
        for part in dotted.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return default
            cur = cur[part]
        return cur