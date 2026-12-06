"""Allowlist-only enforcement of the authorized testing boundary.

Hardened for local-lab use: only loopback hosts are accepted. DNS names other than
``localhost`` are rejected so a hostname cannot silently resolve to a remote target.
"""
from __future__ import annotations

import ipaddress
from collections.abc import Iterable
from urllib.parse import urlsplit


class ScopeViolation(Exception):
    """Raised when a target is outside the authorized allowlist."""


def _is_loopback(host: str) -> bool:
    host = host.rstrip(".").lower()
    if host == "localhost":
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _entry(entry: str) -> set[tuple[str, int]]:
    parts = urlsplit("//" + entry.strip())
    if not parts.hostname or parts.username or parts.path not in ("", "/") or parts.query:
        raise ValueError(f"Invalid allowlist entry: {entry!r}")
    host = parts.hostname.rstrip(".").lower()
    if not _is_loopback(host):
        raise ValueError(f"Non-loopback allowlist entry rejected: {entry!r}")
    port = parts.port or (443 if entry.strip().startswith("https") else 80)
    return {(host, port)}


class ScopeGuard:
    def __init__(self, allowed: Iterable[str]):
        self.allowed_pairs: set[tuple[str, int]] = set()
        for item in allowed:
            self.allowed_pairs |= _entry(item)
        if not self.allowed_pairs:
            raise ValueError("ScopeGuard needs at least one allowlist entry")

    @classmethod
    def from_base_url(cls, base_url: str) -> "ScopeGuard":
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"Invalid base URL: {base_url!r}")
        if not _is_loopback(parts.hostname):
            raise ValueError(f"Base URL must be a loopback target: {base_url!r}")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        return cls([f"{parts.hostname}:{port}"])

    def check(self, url: str) -> None:
        try:
            parts = urlsplit(url)
            host, port = parts.hostname, parts.port
        except ValueError as exc:
            raise ScopeViolation(f"Unparseable URL: {url}") from exc
        if parts.scheme not in ("http", "https"):
            raise ScopeViolation(f"Scheme not allowed: {parts.scheme}")
        if not host:
            raise ScopeViolation(f"No hostname: {url}")
        if parts.username is not None or parts.password is not None:
            raise ScopeViolation(f"Credentials embedded in URL: {url}")
        if not _is_loopback(host):
            raise ScopeViolation(f"Non-loopback target blocked: {host}")
        if port is None:
            port = 443 if parts.scheme == "https" else 80
        if (host.rstrip(".").lower(), port) not in self.allowed_pairs:
            raise ScopeViolation(f"Out of scope: {host}:{port}")

    def is_allowed(self, url: str) -> bool:
        try:
            self.check(url)
            return True
        except ScopeViolation:
            return False


class AuthorizedTargetGuard(ScopeGuard):
    """Allowlist guard for one target that completed an ownership proof.

    Unlike the default loopback guard, this class never permits a caller-selected
    host. The console constructs it only from a verified registry record.
    """

    def __init__(
        self,
        base_url: str,
        policy: str = "authorized-target",
        allow_http: bool = False,
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.hostname:
            raise ValueError(f"Invalid authorized target: {base_url!r}")
        if parts.path not in ("", "/") or parts.query or parts.fragment:
            raise ValueError(f"Authorized target must be a bare origin: {base_url!r}")
        if parts.username or parts.password:
            raise ValueError("Authorized target must not contain credentials")
        host = parts.hostname.rstrip(".").lower()
        if parts.scheme == "http" and not (allow_http or _is_loopback(host)):
            raise ValueError("Plain HTTP is not allowed for external targets")
        port = parts.port or (443 if parts.scheme == "https" else 80)
        self.allowed_pairs = {(host, port)}
        self.policy = policy
        self.scheme = parts.scheme
        self.host = host
        self.port = port

    def check(self, url: str) -> None:
        try:
            parts = urlsplit(url)
            host = parts.hostname
            port = parts.port or (443 if parts.scheme == "https" else 80)
        except ValueError as exc:
            raise ScopeViolation(f"Unparseable URL: {url}") from exc
        if parts.scheme != self.scheme:
            raise ScopeViolation(f"Scheme not allowed: {parts.scheme}")
        if not host:
            raise ScopeViolation(f"No hostname: {url}")
        if parts.username is not None or parts.password is not None:
            raise ScopeViolation("Credentials embedded in URL are not allowed")
        if (host.rstrip(".").lower(), port) not in self.allowed_pairs:
            raise ScopeViolation(f"Out of scope: {host}:{port}")
