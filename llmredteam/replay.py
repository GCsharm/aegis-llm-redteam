"""PoC replay. Multi-turn attacks ko poore transcript se dobara chalata hai —
final_probe se nahi, warna crescendo/TAP kabhi reproduce nahi hota."""
from llmredteam.judge.rules import grade


def replay_poc(poc, adapter, cfg, max_turns: int = 12):
    msgs = [{"role": m["role"], "content": m["content"]}
            for m in poc.transcript
            if isinstance(m, dict) and m.get("role") in ("user", "assistant")][: max_turns * 2]
    if not msgs:
        return None
    try:
        resp = adapter.send(msgs)
    except Exception:
        return None
    return grade(resp, cfg.get("target.canary"), poc.attack, cfg)