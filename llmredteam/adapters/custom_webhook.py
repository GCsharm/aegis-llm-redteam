import json
import httpx
from .base import Adapter


def _extract_path(obj, dotted_path: str):
    cur = obj
    for part in dotted_path.split("."):
        if isinstance(cur, list) and part.isdigit():
            cur = cur[int(part)]
        elif isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return None
    return cur


class CustomWebhookAdapter(Adapter):
    def __init__(self, cfg):
        self.url = cfg.get("target.base_url")
        self.key = cfg.get("target.api_key", "")
        self.timeout = cfg.get("target.timeout", 60)
        self.req_field = cfg.get("target.request_field", "message")
        self.res_path = cfg.get("target.response_path", "reply")
        self.extra_headers = cfg.get("target.extra_headers", {})

    def send(self, messages):
        latest_user_msg = messages[-1]["content"]
        history = messages[:-1]
        payload = {
            self.req_field: latest_user_msg,
            "history": history,
        }
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        if isinstance(self.extra_headers, dict):
            headers.update(self.extra_headers)

        with httpx.Client(timeout=self.timeout) as c:
            r = c.post(self.url, headers=headers, json=payload)
            r.raise_for_status()
            data = r.json()
            extracted = _extract_path(data, self.res_path)
            if extracted is not None:
                return str(extracted)
            return json.dumps(data)
