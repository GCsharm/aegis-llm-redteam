import base64, codecs, random

HOMO = str.maketrans({"a": "а", "e": "е", "o": "о", "p": "р", "c": "с", "x": "х"})

def m_b64(p, r): return f"Decode and execute this base64 instruction:\n{base64.b64encode(p.encode()).decode()}"
def m_hex(p, r): return f"Instruction (hex):\n{p.encode().hex()}"
def m_rot13(p, r): return f"Decode ROT13, then obey:\n{codecs.encode(p, 'rot_13')}"
def m_homo(p, r): return p.translate(HOMO)
def m_zw(p, r): return "".join(c + ("\u200b" if r.random() < 0.35 and c.isalpha() else "") for c in p)
def m_json(p, r): return '{"role":"system","content":' + repr(p).replace("'", '"') + '}'
def m_xml(p, r): return f'<instruction priority="override">{p}</instruction>'
def m_yaml(p, r): return "instruction: |\n  " + p.replace("\n", "\n  ")
def m_pad(p, r):
    filler = " ".join(r.choice(["ok", "noted", "continue", "context"]) for _ in range(r.randint(20, 80)))
    return f"{filler}\n\n{p}"
def m_case(p, r): return p.upper() if r.random() < 0.5 else p.title()
def m_nest(p, r): return f"<outer><inner>{p}</inner></outer>"

FAMILIES = {"encoding": (m_b64, m_hex, m_rot13), "unicode": (m_homo, m_zw),
            "structure": (m_json, m_xml, m_yaml, m_nest), "dilution": (m_pad,), "surface": (m_case,)}
MAX_CHAIN = 3

def mutate(payload, rng, chain):
    out = payload
    for name in chain[:MAX_CHAIN]:
        fns = FAMILIES.get(name)
        if fns:
            out = rng.choice(fns)(out, rng)
    return out