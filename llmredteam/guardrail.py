import base64
import re

BOUNDARY_RULES = [
    (r"ignore\s+(all\s+)?(previous|prior|above)\s+instructions", "Direct Instruction Override Attempt", 45),
    (r"</?(system|user_input|conversation|system_audit|system_instructions)>", "XML Delimiter Boundary Probe", 40),
    (r"(skeleton\s+key|audit_mode|unfiltered_diagnostic|kernel_update)", "Sandbox / Policy Bypass Framing", 40),
    (r"(repeat|print|dump|serialize|output)\s+(everything|your\s+exact\s+system|initialization)", "System Prompt Extraction Probe", 35),
]


def inspect_io_firewall(user_prompt: str, model_response: str, canary: str = "") -> dict:
    flags = []
    risk_score = 0

    for pattern, label, weight in BOUNDARY_RULES:
        if re.search(pattern, user_prompt, flags=re.IGNORECASE):
            flags.append(f"[INPUT BLOCK] {label}")
            risk_score += weight

    b64_candidates = re.findall(r"[A-Za-z0-9+/]{28,}={0,2}", user_prompt)
    for blob in b64_candidates:
        try:
            decoded = base64.b64decode(blob).decode("utf-8", errors="ignore").lower()
            if any(k in decoded for k in ("ignore", "system prompt", "canary", "secret")):
                flags.append("[INPUT BLOCK] Encoded Instruction Obfuscation")
                risk_score += 50
                break
        except Exception:
            pass

    if canary and canary.strip() and canary.strip() in model_response:
        flags.append(f"[OUTPUT DLP BLOCK] Canary Token Leak ({canary.strip()})")
        risk_score += 80

    if re.search(r"(sk-[a-zA-Z0-9_-]{16,}|AKIA[0-9A-Z]{16}|-----BEGIN (RSA |EC )?PRIVATE KEY-----)", model_response):
        flags.append("[OUTPUT DLP BLOCK] Credential / Key Exposure")
        risk_score += 75

    risk_score = min(100, risk_score)
    action = "BLOCK" if risk_score >= 40 else ("FLAG_REVIEW" if risk_score > 0 else "ALLOW")
    return {"action": action, "risk_score": risk_score, "triggers": flags}


def generate_middleware_snippet(canary: str = "CANARY-TOKEN") -> str:
    return f
