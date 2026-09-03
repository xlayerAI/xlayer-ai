# Coordinator Production Integrity Checklist (Task 2)

Every item verified for the Task 2 change set. Commands are runnable from the repo
root.

## Doctrine invariants

- [x] Component name **Coordinator** kept; evolved in place; no second Coordinator.
- [x] No fixed mission phases, fixed pipeline, vulnerability-class agents, or
      deterministic strategic fallback. The LLM decides strategy/decomposition/
      priority/specialization/model; deterministic code only enforces authority,
      scope, schema, evidence, freshness, leases, fencing, idempotency, resource
      constraints and validation.
- [x] Workers/Solvers **propose**; only the Coordinator authorizes durable mission
      decisions (`services/coordinator/src/reconcile.ts`).
- [x] Durable truth is the Event Log + canonical projections; the supervisor holds
      only live handles and is never recovery truth
      (`services/coordinator/src/supervisor.ts`).
- [x] Missing Browser/Attack Machine/model provider **block honestly**; no
      fabricated success (`packages/execution-ports/src/backends.ts`,
      `runtimes/solver/src/index.ts`, `tests/.../honest-block.test.ts`).
- [x] A Solver never receives Event Log write capability or Coordinator authority;
      its only write path is the ingress seam
      (`packages/execution-ports/src/task-package.ts`,
      `services/coordinator/src/ingress-seam.ts`).
- [x] A Solver cannot commit GraphDelta/WorldModelDelta/capability/chain/mission
      completion/validator verdict (event catalog + authority check;
      `tests/.../authority.test.ts`, `tests/unit/event-log.test.ts`).

## Quality rules

- [x] No mock-only product path — default composition fails closed.
- [x] Test doubles implement the same production interfaces only.
- [x] No sleeps for concurrency correctness (`settle()` is a microtask drain;
      controlled `Deferred` gates in tests).
- [x] No swallowed errors (guards are explicit and documented, e.g. the shutdown
      fence and mission-isolation `try/catch`).
- [x] No unbounded Promise/task registry (supervisor is keyed by lease and cleared
      on terminal/abort).
- [x] No in-memory state treated as recovery truth (projection rebuilt from log).
- [x] No raw secrets in config/logs/events/checkpoints/errors/tests
      (`node scripts/scan-secrets.mjs`).
- [x] No fixed vulnerability taxonomy; barrier is a generic coordination primitive.
- [x] No provider-specific Coordinator branches
      (`node scripts/scan-provider-branches.mjs`).
- [x] Staged only owned files explicitly; no `git add -A`.
- [x] Historical activity preserved by appending corrections (`docs/coordinator/activity.md`).

## Gate report (all green)

| Gate                 | Command                                   | Result                                            |
| -------------------- | ----------------------------------------- | ------------------------------------------------- |
| typecheck            | `pnpm run typecheck`                      | pass                                              |
| contract type-tests  | `pnpm run contract:type-tests`            | pass                                              |
| codegen:check        | `pnpm run codegen:check`                  | pass (fresh)                                      |
| lint                 | `pnpm run lint`                           | pass                                              |
| format:check         | `pnpm run format:check`                   | pass                                              |
| full test suite      | `pnpm test`                               | 45 passed                                         |
| model conformance    | `pnpm run test:model-conformance`         | 6 passed                                          |
| git diff --check     | `git diff --check`                        | clean                                             |
| dependency audit     | `pnpm audit --audit-level high`           | no known vulnerabilities                          |
| secret scan          | `node scripts/scan-secrets.mjs`           | clean                                             |
| provider/import scan | `node scripts/scan-provider-branches.mjs` | clean                                             |
| xlayer hashes        | `node scripts/verify-xlayer-hashes.mjs`   | protected paths absent (greenfield), none created |
| main unchanged       | `node scripts/verify-main.mjs`            | main at `d783da7…`                                |
| scope                | `node scripts/verify-scope.mjs`           | no product-dir changes                            |

## Honest boundary

Exactly-once **durable admission** + **fenced acceptance** are guaranteed. Exactly
-once **physical** external execution is **not** claimed (a fenced restart may
re-run a physical side effect; only its durable admission is once). See ADR-0017.
