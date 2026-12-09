import json, shlex


def curl_for(cfg, messages):
    body = json.dumps({"model": cfg.get("target.model"), "messages": messages})
    return (f"curl -sS '{cfg.get('target.base_url')}' \\\n"
            f"  -H 'Authorization: Bearer $TARGET_API_KEY' \\\n"
            f"  -H 'Content-Type: application/json' \\\n"
            f"  -d {shlex.quote(body)}")