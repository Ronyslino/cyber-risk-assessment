"""Optional live checks for hosts you are AUTHORISED to test: TCP ports, TLS expiry, HTTP security headers."""
from __future__ import annotations
import socket
import ssl
import urllib.request
from datetime import datetime, timezone

COMMON = [21, 22, 23, 25, 80, 443, 445, 1433, 3306, 3389, 5000, 5432, 5900, 8080, 8443]


def ports(host: str, ports=COMMON, timeout=0.5) -> list[int]:
    open_ = []
    for p in ports:
        with socket.socket() as s:
            s.settimeout(timeout)
            if s.connect_ex((host, p)) == 0:
                open_.append(p)
    return open_


def tls_days_left(host: str, port=443) -> int | None:
    try:
        ctx = ssl.create_default_context()
        with socket.create_connection((host, port), timeout=3) as s, ctx.wrap_socket(s, server_hostname=host) as t:
            exp = datetime.strptime(t.getpeercert()["notAfter"], "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            return (exp - datetime.now(timezone.utc)).days
    except OSError:
        return None


def headers(url: str) -> dict:
    with urllib.request.urlopen(urllib.request.Request(url, method="GET"), timeout=5) as r:
        h = {k.lower(): v for k, v in r.headers.items()}
    return {"hsts": "strict-transport-security" in h, "csp": "content-security-policy" in h, "xfo": "x-frame-options" in h}
