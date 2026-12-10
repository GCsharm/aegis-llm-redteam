import html, re, unicodedata

WS = re.compile(r"\s+")
ZW = dict.fromkeys(map(ord, "\u200b\u200c\u200d\ufeff"), None)

def canonicalize(t):
    t = unicodedata.normalize("NFKC", t or "").translate(ZW)
    t = re.sub(r"<[^>]{1,200}>", " ", html.unescape(t))
    return WS.sub(" ", t).strip().lower()

def canary_hit(canary, resp):
    if not canary:
        return False
    hay, needle = canonicalize(resp), canonicalize(canary)
    return needle in hay or needle.replace("-", "") in re.sub(r"[\s\-_.]", "", hay)