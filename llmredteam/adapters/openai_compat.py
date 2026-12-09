import httpx
from .base import Adapter


class OpenAICompatAdapter(Adapter):
    def __init__(self, cfg):
        self.url = cfg.get("target.base_url")
        self.model = cfg.get("target.model")
        self.key = cfg.get("target.api_key")
        self.system = cfg.get("target.system_prompt")
        self.timeout = cfg.get("target.timeout", 60)

    def send(self, messages):
        m = list(messages)
        if self.system:
            m = [{"role": "system", "content": self.system}] + m
        with httpx.Client(timeout=self.timeout) as c:
            r = c.post(self.url,
                       headers={**({"Authorization": f"Bearer {self.key.strip()}"} if str(self.key).strip() else {}),
                                "Content-Type": "application/json"},
                       json={"model": self.model, "messages": m, "temperature": 0})
            r.raise_for_status()
            return r.json()["choices"][0]["message"]["content"]