from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass
from urllib.parse import urlsplit

from .domain import ScopePolicy, Target


@dataclass(frozen=True, slots=True)
class ScopeDecision:
    allowed: bool
    reason: str


class ScopeEngine:
    """Fail-closed policy evaluator. It never expands an engagement scope."""

    def __init__(self, policy: ScopePolicy) -> None:
        self.policy = policy

    def evaluate(self, target: Target, *, resolve_dns: bool = True) -> ScopeDecision:
        try:
            parsed = urlsplit(target.url)
            host = (parsed.hostname or "").rstrip(".").lower()
            port = parsed.port or (443 if parsed.scheme == "https" else 80)
        except ValueError as exc:
            return ScopeDecision(False, f"invalid URL: {exc}")

        if not parsed.scheme or not host:
            return ScopeDecision(False, "target must include a scheme and hostname")
        if parsed.username or parsed.password:
            return ScopeDecision(False, "credentials in target URLs are not allowed")
        if parsed.fragment:
            return ScopeDecision(False, "URL fragments are not valid execution targets")
        if parsed.scheme.lower() not in self.policy.allowed_schemes:
            return ScopeDecision(False, f"scheme {parsed.scheme!r} is not authorized")
        if port not in self.policy.allowed_ports:
            return ScopeDecision(False, f"port {port} is not authorized")
        if not self._host_matches(host):
            return ScopeDecision(False, f"host {host!r} is not authorized")

        if not self.policy.allow_private_networks:
            addresses = self._resolve(host) if resolve_dns else self._literal_addresses(host)
            if not addresses and resolve_dns:
                return ScopeDecision(False, f"host {host!r} could not be resolved")
            for address in addresses:
                if not address.is_global:
                    return ScopeDecision(False, f"non-public address {address} is not authorized")

        return ScopeDecision(True, "target is inside the declared scope")

    def _host_matches(self, host: str) -> bool:
        for pattern in self.policy.allowed_hosts:
            normalized = pattern.rstrip(".").lower()
            if normalized.startswith("*."):
                suffix = normalized[1:]
                if host.endswith(suffix) and host != suffix[1:]:
                    return True
            elif host == normalized:
                return True
        return False

    @staticmethod
    def _literal_addresses(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        try:
            return [ipaddress.ip_address(host)]
        except ValueError:
            return []

    @staticmethod
    def _resolve(host: str) -> list[ipaddress.IPv4Address | ipaddress.IPv6Address]:
        literal = ScopeEngine._literal_addresses(host)
        if literal:
            return literal
        try:
            records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
        except socket.gaierror:
            return []
        return sorted({ipaddress.ip_address(record[4][0]) for record in records}, key=str)
