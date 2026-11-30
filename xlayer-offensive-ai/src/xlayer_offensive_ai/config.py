from __future__ import annotations

import json
from pathlib import Path

from .domain import ScopePolicy


def load_scope_policy(path: Path) -> ScopePolicy:
    data = json.loads(path.read_text(encoding="utf-8"))
    required = {"name", "allowed_hosts", "allowed_ports"}
    missing = sorted(required - data.keys())
    if missing:
        raise ValueError(f"scope policy is missing required keys: {', '.join(missing)}")

    max_requests = int(data.get("max_requests", 10))
    if max_requests < 1:
        raise ValueError("max_requests must be at least 1")

    return ScopePolicy(
        name=str(data["name"]),
        allowed_hosts=tuple(str(item).lower() for item in data["allowed_hosts"]),
        allowed_ports=tuple(int(item) for item in data["allowed_ports"]),
        allowed_schemes=tuple(str(item).lower() for item in data.get("allowed_schemes", ["https"])),
        allow_private_networks=bool(data.get("allow_private_networks", False)),
        max_requests=max_requests,
    )
