from __future__ import annotations

import re
from dataclasses import dataclass


@dataclass(frozen=True, slots=True)
class SecretMatch:
    kind: str
    line: int
    redacted: str


class SecretScanner:
    """Conservative pre-ingestion scanner for common credential material."""

    _patterns = {
        "private_key": re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
        "aws_access_key": re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
        "github_token": re.compile(r"\bgh[opsu]_[A-Za-z0-9]{30,255}\b"),
        "bearer_token": re.compile(r"(?i)\bbearer\s+[A-Za-z0-9._~+/=-]{20,}"),
        "assigned_secret": re.compile(
            r"(?i)\b(?:api[_-]?key|secret|token|password)\s*[:=]\s*['\"]?[^\s'\"]{12,}"
        ),
    }

    def scan(self, text: str) -> tuple[SecretMatch, ...]:
        matches = []
        for line_number, line in enumerate(text.splitlines(), start=1):
            for kind, pattern in self._patterns.items():
                for match in pattern.finditer(line):
                    matches.append(
                        SecretMatch(
                            kind=kind,
                            line=line_number,
                            redacted=self._redact(match.group(0)),
                        )
                    )
        return tuple(matches)

    @staticmethod
    def _redact(value: str) -> str:
        if len(value) <= 8:
            return "*" * len(value)
        return f"{value[:4]}...{value[-4:]}"
