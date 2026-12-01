from __future__ import annotations

import argparse
import asyncio
import json
import sys
from pathlib import Path

from .config import load_scope_policy
from .domain import Target
from .orchestrator import Coordinator, ScopeDeniedError
from .replay import ReplayEngine
from .scope import ScopeEngine
from .storage import SQLiteEventStore, SQLiteSnapshotStore
from .workers import HttpMetadataWorker


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="xlayer-offensive")
    subparsers = parser.add_subparsers(dest="command", required=True)
    for command in ("plan", "run"):
        subparser = subparsers.add_parser(command)
        subparser.add_argument("--scope", required=True, type=Path)
        subparser.add_argument("--target", required=True)
    replay = subparsers.add_parser("replay")
    replay.add_argument("--database", required=True, type=Path)
    replay.add_argument("--mission", required=True)
    replay.add_argument("--use-snapshot", action="store_true")
    return parser


async def _run(args: argparse.Namespace) -> int:
    if args.command == "replay":
        with (
            SQLiteEventStore(args.database) as events,
            SQLiteSnapshotStore(args.database) as snapshots,
        ):
            result = ReplayEngine(events, snapshots).replay(
                args.mission,
                use_snapshot=args.use_snapshot,
            )
        print(
            json.dumps(
                {
                    "events_replayed": result.events_replayed,
                    "fingerprint": result.fingerprint,
                    "mission_id": result.mission_id,
                    "sequence": result.sequence,
                    "state": result.state,
                },
                sort_keys=True,
            )
        )
        return 0

    policy = load_scope_policy(args.scope)
    target = Target(args.target)

    if args.command == "plan":
        decision = ScopeEngine(policy).evaluate(target, resolve_dns=False)
        print(json.dumps({"allowed": decision.allowed, "reason": decision.reason}, sort_keys=True))
        return 0 if decision.allowed else 2

    coordinator = Coordinator(policy, workers=(HttpMetadataWorker(),))
    try:
        await coordinator.run(target)
    except ScopeDeniedError as exc:
        print(json.dumps({"error": "scope_denied", "reason": str(exc)}), file=sys.stderr)
        return 2
    except Exception as exc:
        print(json.dumps({"error": "execution_failed", "reason": str(exc)}), file=sys.stderr)
        return 3

    for event in coordinator.event_bus.history:
        print(json.dumps(event.to_dict(), sort_keys=True))
    return 0


def main() -> None:
    args = build_parser().parse_args()
    try:
        raise SystemExit(asyncio.run(_run(args)))
    except (KeyError, OSError, ValueError, json.JSONDecodeError) as exc:
        print(json.dumps({"error": "invalid_input", "reason": str(exc)}), file=sys.stderr)
        raise SystemExit(2) from exc


if __name__ == "__main__":
    main()
