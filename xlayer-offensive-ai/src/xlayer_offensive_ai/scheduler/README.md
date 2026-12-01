# Scheduler

The scheduler package provides three deterministic control-plane primitives:

- `InformationGainScheduler` ranks dependency-ready tasks by expected information gain,
  confidence, urgency, and bounded estimated cost.
- `BudgetLedger` atomically reserves multiple engagement resources before dispatch, commits actual
  consumption, and releases unused reservations.
- `LeaseRegistry` enforces one active owner per task, supports heartbeat renewal and explicit
  release, and makes expired work eligible for reassignment.

These are local reference implementations. Distributed adapters must preserve their ordering,
budget, ownership, and idempotency invariants.
