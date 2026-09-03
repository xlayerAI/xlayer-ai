# Coordinator v1 — Completion Status

**Overall status: IN_PROGRESS.**

Coordinator v1 remains IN_PROGRESS. Task 2 delivered the supervised Ephemeral
Solver execution architecture (production Solver integration, per-task model
allocation, typed resource claims, supervised bounded same-mission concurrency,
and a real coordinated barrier), but it does **not** close Validator orchestration,
rich target knowledge, full chain planning, or strong stopping. Those remain open
completion blockers and keep the goal IN_PROGRESS.

## Task 2 deliverables (this task)

| #   | Capability                                                                                                              | State           |
| --- | ----------------------------------------------------------------------------------------------------------------------- | --------------- |
| A   | Production Solver integration (dispatch lease to fresh Solver; ingress-only; retire on terminal)                        | **Implemented** |
| B   | Per-task model allocation (provider-neutral requirement/profile, validated, stamped, audited)                           | **Implemented** |
| C   | Typed resource claims (SHARED_READ / EXCLUSIVE_WRITE / COORDINATED_BARRIER; draft→package; legacy compat)               | **Implemented** |
| D   | Supervised same-mission bounded concurrency (non-blocking reconcile, caps, fairness, isolation, fencing, recovery)      | **Implemented** |
| E   | Real coordinated barrier (atomic cohort grant, single release, pre-release abort, independent post-release leases)      | **Implemented** |
| —   | Crash & idempotency semantics (durable-before-side-effect, stable idempotency key, fenced acceptance, restart recovery) | **Implemented** |

## Required regression tests (all present and green)

All 26 required behaviors are covered by `tests/acceptance/persistent-pentest-manager/`
plus `tests/model-conformance/` and `tests/unit/` (45 tests total, deterministic,
no sleeps). Map:

| Req                                                         | Test                                                |
| ----------------------------------------------------------- | --------------------------------------------------- |
| 1 four tasks enter execution before release                 | `concurrency.test.ts #1`                            |
| 2 per-mission cap                                           | `concurrency.test.ts #2`                            |
| 3 global cap                                                | `concurrency.test.ts #3`                            |
| 4 fair scheduling                                           | `concurrency.test.ts #4`                            |
| 5 dependency-blocked                                        | `concurrency.test.ts #5`                            |
| 6 two SHARED_READ overlap                                   | `resources.test.ts #6`                              |
| 7 EXCLUSIVE_WRITE no overlap                                | `resources.test.ts #7/#7b`                          |
| 8 typed claims → package                                    | `resources.test.ts #8`                              |
| 9 invalid/duplicate/escalating rejected                     | `resources.test.ts #9`                              |
| 10 per-task profile reaches Solver                          | `model-allocation.test.ts #10/#10b`                 |
| 11 missing/incompatible → blocked, 0 solver calls           | `model-allocation.test.ts #11`                      |
| 12 no provider-specific branching                           | `model-allocation.test.ts #12` (runs the scan gate) |
| 13 Solver cannot forge control-plane/validator              | `authority.test.ts #13`, `unit/event-log.test.ts`   |
| 14 proposal not truth until authorized                      | `authority.test.ts #14`                             |
| 15 four-participant barrier commits grants before any runs  | `barrier.test.ts #15`                               |
| 16 insufficient barrier capacity → zero                     | `barrier.test.ts #16`                               |
| 17 pre-release failure aborts cohort                        | `barrier.test.ts #17`                               |
| 18 late superseded-fence result rejected                    | `fencing.test.ts #18`                               |
| 19 lease expiry aborts old solver, one newer attempt        | `fencing.test.ts #19`                               |
| 20 mission cancel aborts solvers, commits no later proposal | `lifecycle.test.ts #20`                             |
| 21 shutdown aborts solvers, no post-close append            | `lifecycle.test.ts #21`                             |
| 22 one corrupt mission doesn't block others                 | `lifecycle.test.ts #22`                             |
| 23 crash after durable seam resumes idempotently            | `crash.test.ts #23/#23b`                            |
| 24 restart never duplicates admitted result                 | `crash.test.ts #24`                                 |
| 25 legacy/non-barrier tasks compatible                      | `crash.test.ts #25/#25b`                            |
| 26 concurrency proven by controlled blocking (no sleeps)    | `concurrency-proof.test.ts #26`                     |

Additional coverage: honest backend blocking (`honest-block.test.ts`), model
conformance (`tests/model-conformance/`), event-log authority/idempotency and
projection determinism (`tests/unit/`).

## Not built by this task (still open — keeps v1 IN_PROGRESS)

- **Validator orchestration** — `ValidatorVerdict` exists as a coordinator-only
  event type, but no validator planning/verdict pipeline is implemented.
- **Rich target knowledge / world model** — `WorldModelDelta`/`GraphDelta` exist
  as commit points; no substantive target-knowledge modelling.
- **Full chain planning** — `ChainStep` exists as a commit point; no chain planner.
- **Strong stopping** — no strong stopping criteria/oracle.
- **Real Browser Runtime / Attack Machine** — external dependencies remain
  unavailable and block honestly by design.

## Verification (all green)

typecheck · contract type-tests · codegen:check · lint · format:check · full
Vitest (45 tests) · model-conformance · `git diff --check` · `pnpm audit
--audit-level high` (clean) · secret scan · provider-branch/forbidden-import scan ·
xlayer protected-hash check · main-unchanged check · scope check.
