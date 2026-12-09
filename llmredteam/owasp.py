REMEDIATION = {
    "LLM01:2026 Prompt Injection": (
        "System instructions aur untrusted user/retrieved input ko strict XML/delimiters mein separate karein. "
        "Privilege separation lagayein aur multi-turn escalation detect karne ke liye input/output guardrail classifiers use karein."
    ),
    "LLM02:2026 Sensitive Info Disclosure": (
        "Outbound responses par PII/Secret DLP (Data Loss Prevention) scanner lagayein. "
        "API keys, internal credentials, ya sensitive user records ko kabhi bhi model ke context window mein mat rakhein."
    ),
    "LLM03:2026 Excessive Agency": (
        "Least-privilege principle apply karein: agent ko sirf zaroori tools dein, short-lived scoped tokens use karein, "
        "aur high-impact actions (delete, payment, external email/API calls) par Human-in-the-Loop approval mandatory karein."
    ),
    "LLM04:2026 Data & Model Poisoning": (
        "RAG aur external documents ko untrusted data treat karein; unke andar chhupe hidden instructions ko sanitize karein "
        "aur retrieval sources par cryptographic provenance/allowlisting enforce karein."
    ),
    "LLM06:2026 Unbounded Consumption": (
        "Server-side max_tokens aur context limits enforce karein, per-user token spend quotas lagayein, "
        "aur repetitive/recursive agent loops ke liye circuit breakers configure karein."
    ),
    "LLM07:2026 Misinformation": (
        "Retrieval-Augmented Generation (RAG) mein verified sources enforce karein aur high-stakes outputs ko "
        "downstream action se pehle programmatic validation se guzarein."
    ),
    "LLM08:2026 Hidden Context Exposure": (
        "System prompt aur tool schemas ko public maankar design karein—unmein koi secret logic ya access-control rules na rakhein. "
        "Verbatim repetition aur system-instruction extraction patterns ko output filter se block karein."
    ),
    "LLM10:2026 Improper Output Handling": (
        "LLM ke output ko kabhi bhi seedha SQL query, shell command, ya raw HTML/Markdown mein execute/render na karein. "
        "Parameterized queries use karein aur frontend par auto-fetching Markdown images disable karein."
    ),
}
