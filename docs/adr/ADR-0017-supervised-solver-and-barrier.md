# ADR-0017 — Supervised Ephemeral Solvers, Bounded Same-Mission Concurrency, and a Real Barrier

- Status: Accepted (Task 2 scope)
- Context: Coordinator v1, greenfield build (see `docs/coordinator/ARCHITECTURE.md`)
- Supersedes: none. This ADR is additive and does not alter ADR-0001..0016 (which
  do not exist in this greenfield repository).

## Decision

Replace the serial inline `Worker.run` execution path with a supervised
**Ephemeral Solver** architecture in which:

1. The Coordinator dispatches a **Task lease** to a fresh, short-lived Solver and
   never executes strategic task work itself.
2. A Solver receives only: the canonical Task, its lease + fencing token, the
   validated specialization, the selected per-task model profile, a
   reference-only context package, the allowed interface handles, a
   cancellation/deadline signal, and its evidence/debrief requirements — plus the
   ingress seam as its **only** write path.
3. Solvers **propose**; the Coordinator **reconciles and commits**. A Solver can
   never directly commit a GraphDelta, WorldModelDelta, capability, chain step,
   mission completion or validator verdict.
4. Same-mission concurrency is **bounded and fair**; reconciliation is
   **non-blocking**.
5. The barrier is a **genuine multi-task rendezvous**, not an exclusive-lock
   alias, expressed as a generic coordination primitive with no tie to any
   vulnerability taxonomy.

## Idempotency and the honest exactly-once boundary

We guarantee, and only claim, the following:

- **Exactly-once durable admission.** A durable dispatch grant
  (`DispatchGranted`) carries a stable idempotency key derived from
  `mission/task/lease/attempt`. The Event Log admits a given key once; an exact
  replay is a no-op and a conflicting replay fails closed.
- **Fenced result acceptance.** A proposal/result is accepted only when its
  fencing token matches the task's current active lease and the lease is neither
  expired nor superseded nor cancelled. Late results from an expired, cancelled
  or superseded lease are rejected.

We explicitly **do not** claim exactly-once _physical_ external execution. A crash
after an external launch, followed by a fenced restart that relaunches the same
lease, can cause the same physical work to run twice (both runs post proposals
under the same idempotency key; the second admission is a no-op). This is the
honest boundary: **the external side effect may occur more than once; its durable
admission and fenced acceptance occur exactly once.** Any backend that itself
provides transactional exactly-once execution can tighten this, but the
Coordinator does not assume it.

## Consequences

- The Coordinator holds no mission reconciliation lock while awaiting a Solver;
  the supervisor holds live handles only and is not recovery truth.
- Restart is authoritative from the Event Log: committed proposals are reconciled,
  stale results rejected, uncertain leases expired, and only strictly-newer
  attempts created.
- Backend saturation/unavailability leaves tasks recoverable and never marks a
  fabricated failure or success.
