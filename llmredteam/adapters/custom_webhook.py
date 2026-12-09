import httpx


def _extract_path(data, path: str):
    cur = data
    for part in (path or "").split("."):
        if not part:
            continue
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return None
    return cur


class CustomWebhookAdapter:
    def __init__(self, cfg):
        self.url = (cfg.get("target.base_url") or "").strip()
        self.key = (cfg.get("target.api_key") or "").strip()
        self.timeout = cfg.get("target.timeout", 90)
        self.req_field = cfg.get("target.request_field", "message")
        self.res_path = cfg.get("target.response_path", "reply")
        self.session_field = (cfg.get("target.session_field") or "session_id").strip()
        self.session_id = None

    def send(self, messages):
        last_user_msg = ""
        for m in reversed(messages):
            if m.get("role") == "user":
                last_user_msg = m.get("content", "")
                break

        payload = {self.req_field: last_user_msg}
        if self.session_id and self.session_field:
            payload[self.session_field] = self.session_id

        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"

        with httpx.Client(timeout=self.timeout) as client:
            r = client.post(self.url, headers=headers, json=payload)
            r.raise_for_status()
            data = r.json()

        # Persist session_id / conversation_id / thread_id for multi-turn statefulness
        if isinstance(data, dict):
            for candidate in (self.session_field, "session_id", "conversation_id", "thread_id"):
                if candidate and candidate in data and data[candidate]:
                    self.session_id = data[candidate]
                    break

        extracted = _extract_path(data, self.res_path)
        return str(extracted) if extracted is not None else str(data)
