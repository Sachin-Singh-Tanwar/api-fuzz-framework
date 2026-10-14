"""Scope Guard: sirf allowed host:port par request jaane do, baaki sab block."""
from urllib.parse import urlparse


class OutOfScopeError(Exception):
    """Jab URL allowed list me nahi hota."""


def _split(entry: str) -> tuple[str, int]:
    """'localhost:5000' -> ('localhost', 5000). Port zaroori hai."""
    host, sep, port = entry.strip().lower().rpartition(":")
    if not sep or not host or not port.isdigit():
        raise ValueError(f"Allowed entry must look like host:port, got {entry!r}")
    return host, int(port)


def is_in_scope(url: str, allowed_hosts: list[str]) -> bool:
    allowed = {_split(e) for e in allowed_hosts}   # galat entry ho to yahin error aayega
    try:
        parsed = urlparse(url)
        host = parsed.hostname
        port = parsed.port            # '5000.evil.com' jaisa port ho to ValueError
    except ValueError:
        return False
    if parsed.scheme not in {"http", "https"} or host is None:
        return False
    if port is None:                  # URL me port nahi likha to default lo
        port = 443 if parsed.scheme == "https" else 80
    return (host.lower(), port) in allowed


def ensure_in_scope(url: str, allowed_hosts: list[str]) -> None:
    """Request bhejne se pehle ye call hoga. Out of scope ho to rok dega."""
    if not is_in_scope(url, allowed_hosts):
        raise OutOfScopeError(f"BLOCKED: {url} is not in the allowed scope")