import ipaddress
import socket
from urllib.parse import urlparse

BLOCKED_HOSTS = {
    "localhost", "0.0.0.0", "127.0.0.1", "::1",
    "metadata.google.internal", "169.254.169.254"
}


def validate_target_url(url: str, allow_local: bool = False) -> tuple[bool, str]:
    if not url or url == "http://mock":
        return True, "ok"
    try:
        parsed = urlparse(url.strip())
        if parsed.scheme not in ("http", "https"):
            return False, "Only http and https URLs are allowed."
        host = (parsed.hostname or "").lower()
        if not host:
            return False, "Invalid URL hostname."
        if allow_local:
            return True, "ok"
        if host in BLOCKED_HOSTS or host.endswith(".local") or host.endswith(".internal"):
            return False, f"SSRF Guard: Local/Internal host '{host}' is blocked in public mode."
        for info in socket.getaddrinfo(host, None):
            ip_str = info[4][0]
            ip = ipaddress.ip_address(ip_str)
            if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
                return False, f"SSRF Guard: Private or reserved IP ({ip_str}) is blocked."
        return True, "ok"
    except Exception as e:
        return False, f"URL validation failed: {e}"
