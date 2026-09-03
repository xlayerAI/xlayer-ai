# Coordinator v1 — Supervised Ephemeral Solver Architecture

> Status: **IN_PROGRESS** (Coordinator v1 is not complete; see
> `docs/status/coordinator-v1-completion.md`). This document describes the
> architecture delivered by **Task 2 — Production Solver Supervision, Same-Mission
> Concurrency and Real Barrier**.

## Provenance / greenfield note

This workspace was built **greenfield**. The Task 2 prerequisite gate pinned a
branch (`codex/goal-coordinator-v1-completion`), a starting HEAD
(`66ac5891…`), a `main` (`9ae3e09…`) and three protected `xlayer/**` SHA-256
hashes. **None** of those objects exist in the `xlayerAI/xlayer-ai` repository
that this session operates on — its entire history is three commits containing
only the `xlayer AI -LLM/` and `xlayer-ai-website/` product directories, and no
`services/`, `packages/`, `runtimes/`, `apps/`, ADRs or Coordinator code. The
prerequisite gate was therefore reported as failed, and the founder authorized
building the Coordinator architecture new in this repository. The verification
scripts encode the honest invariants that still apply here:

- `scripts/verify-xlayer-hashes.mjs` — the protected `xlayer/**` python files are
  **absent** (greenfield); they are never created or forged.
- `scripts/verify-main.mjs` — `main` is unchanged at its session-start value
  (`d783da7…`) and development is on `claude/coordinator-v1-solver-supervision-6qyr9d`.
- `scripts/verify-scope.mjs` — no change touches `xlayer AI -LLM/**` or
  `xlayer-ai-website/**`.

Toolchain: Node **22.22.2** (the task requested 24.19.0; 24.x is not installed in
this environment), pnpm 10.33.0, TypeScript 5.9, Vitest 3.

## The one-paragraph model

The **Coordinator** is the single authority for durable mission decisions. The
LLM decides strategy, decomposition, priority, specialization and model choice by
emitting **TaskDraft**s and **BarrierSpec**s; deterministic code only enforces
authority, scope, schema, evidence, freshness, leases, fencing, idempotency,
resource constraints and validation. Durable truth is the **Event Log** plus its
canonical **projections** — never an in-memory promise, process registry,
transcript or model output. The Coordinator **dispatches a Task lease to a fresh,
short-lived Solver** rather than executing task work itself; Solvers **propose**
through an ingress seam and the Coordinator **reconciles and commits**. Missing
external backends (Browser Runtime, Attack Machine, an unconfigured model
provider) **block honestly** — mission success is never fabricated.

## Package map

| Package                    | Role                                                                                                                                                                                                                                                                                                       |
| -------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `packages/contracts`       | Canonical contracts: `TaskDraft`/`Task`, `ResourceClaim`, `ModelProfileRequirement`/`ResolvedModelProfile`, `BarrierSpec`, `Lease`, event envelope + payload map, errors, ids. Generated enums + event catalog via `pnpm codegen`.                                                                         |
| `packages/global-state`    | The **Event Log** (append-only, actor-authority, idempotency), the projection state types, the logical clock, `Deferred`.                                                                                                                                                                                  |
| `services/state-projector` | The deterministic **fold** (`applyEvent`) and the live `Projector` that rebuilds authoritative state from the log.                                                                                                                                                                                         |
| `packages/execution-ports` | Ports: the ingress seam interface, honest-blocking Browser/Attack backends, the provider-neutral model registry + invocation port + adapters, the `SolverTaskPackage`, the `Solver`/`SolverFactory` ports. **The only layer where a concrete provider binding may live.**                                  |
| `packages/context-builder` | Reference-only context package assembly.                                                                                                                                                                                                                                                                   |
| `services/coordinator`     | Draft authorization, model allocation, resource validation + ledger, lease/fencing, the **scheduler** (bounded fair concurrency), the **reconciler** (authorization, expiry, barrier release, restart recovery), the **supervisor** (live handles only), the **dispatcher**, and the `Coordinator` facade. |
| `runtimes/solver`          | The ephemeral `EphemeralSolver` + `DefaultSolverFactory`.                                                                                                                                                                                                                                                  |
| `apps/coordinator-service` | The real production composition wiring everything together.                                                                                                                                                                                                                                                |

## Event Log and authority

Every event has a global monotonic `seq`, a `missionId`, a `type`, an `actor`,
a `category`, a logical `at`, an optional `idempotencyKey`, and a typed `payload`.
The generated **event catalog** maps every event type to the single actor
authorized to append it. `EventLog.append(actor, req)` refuses any mismatch
(`AuthorityError`). A Solver is handed only a `ScopedAppender<IngressEventType>`
(the ingress seam), so it can append **only** ingress events — a compile-time
bound reinforced by the runtime authority check. This is why a Solver cannot
forge control-plane, validator or another task's events.

Idempotency: appending with an already-seen key returns the existing event when
the payload is identical (**exact replay = no-op**) and throws
`IdempotencyConflictError` when it differs (**conflicting replay = fail closed**).

## Concurrency (Capability D)

`reconcile()` runs a synchronous fixpoint of `reconciler.pass()` then
`scheduler.pass()`. The scheduler:

- identifies eligible ready tasks (status READY, no live lease, dependencies
  COMPLETED, authority/sandbox/target fresh, mission OPEN);
- admits barrier cohorts atomically (all-or-none);
- dispatches independent tasks **round-robin across missions** so no mission can
  monopolize global capacity;
- respects per-mission (`policy.maxConcurrentTasks`) and global
  (`config.globalMaxConcurrent`) caps, recomputed from the projector after each
  synchronous `DispatchGranted`;
- returns **without awaiting** any Solver.

Each mission's work runs inside a `try/catch`, so a corrupt/failing mission never
blocks unrelated missions. The **supervisor** holds only live `Solver` handles,
`AbortController`s and barrier start-gates — it is explicitly not durable truth.
Solver progress/results return as committed ingress events; `settle()` drives
reconciliation to quiescence deterministically by draining the microtask queue
between synchronous passes (a `setImmediate` event-loop boundary, **not** a timed
sleep).

## Fencing, leases, crash & idempotency

A new attempt derives its fencing token and attempt number from the projection
(`highestFencingToken + 1`, `lastAttempt + 1`), so a newer attempt is **always**
strictly higher — even across a restart. Durable dispatch intent
(`LeaseGranted` → `ResourceClaimGranted` → `DispatchGranted`) is committed
**before** the external side effect (the Solver launch, deferred to a microtask).
The stable idempotency key is `mission::task::lease::attempt`.

- **Crash after grant, before launch** → on restart the projection shows a
  DISPATCH_GRANTED lease with no live handle; `reconciler.recover()` relaunches
  the **same** lease with no new durable grant.
- **Crash after launch** → two physical executions post proposals under the same
  `idempotencyKey#proposal`; the second is a no-op replay. Fenced acceptance +
  idempotent admission guarantee **exactly-once durable admission**.
- Stale/superseded/expired-lease results are rejected (`ProposalRejected`).

See `docs/adr/ADR-0017-supervised-solver-and-barrier.md` for the honest
exactly-once boundary.

## Real barrier (Capability E)

The barrier is a genuine multi-task **rendezvous**, not an exclusive-lock alias:

1. The scheduler admits the whole cohort atomically (leases + claims + a single
   `BarrierCohortGranted`), or none if capacity/resources do not fit.
2. Participants launch with their start-gates **closed**; each runs up to the
   rendezvous and calls `supervisor.arrive(...)`.
3. Only after every cohort grant is durably committed **and** every participant
   has arrived does the reconciler emit `BarrierReleased` and open all gates via
   the single supervisor-controlled release.
4. If any participant fails before release (or the mission is cancelled, or the
   deadline passes), the reconciler emits `BarrierCohortAborted`, revokes the
   cohort's leases and releases its resources.
5. After release each participant keeps its own lease, fencing, evidence and
   debrief.

## What deterministic code enforces vs. what the LLM decides

- **LLM decides:** strategy, decomposition, task priority, specialization,
  per-task model requirement (by capability or profile id), resource claims,
  barrier cohorts.
- **Deterministic code enforces:** authority (event actor), scope (mission match),
  schema, model-profile existence/capability/policy/limits, typed resource-claim
  validity/authority ceilings, leases + fencing, idempotency, concurrency caps +
  fairness, evidence/freshness, and validation relationships.

No fixed mission phases, no fixed pipeline, no vulnerability-class agents, no
deterministic strategic fallback, and no provider-specific branch exist in
Coordinator domain code (enforced by `scripts/scan-provider-branches.mjs`).
