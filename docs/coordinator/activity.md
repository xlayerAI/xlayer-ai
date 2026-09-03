# Coordinator v1 — Activity Log

> Append-only. Corrections are appended as new entries; earlier entries are never
> rewritten.

## 2026-09-02 — Task 2: Production Solver Supervision, Same-Mission Concurrency, Real Barrier

- Ran the Task 2 prerequisite gate. **Result: FAILED.** The pinned branch
  (`codex/goal-coordinator-v1-completion`), starting HEAD (`66ac5891…`), `main`
  (`9ae3e09…`) and the three protected `xlayer/**` hashes do not exist in this
  repository (`xlayerAI/xlayer-ai`), whose full history is three commits with only
  `xlayer AI -LLM/` and `xlayer-ai-website/`. Reported the failure; did not guess
  or repair history.
- Founder authorized building the Coordinator architecture **greenfield** in this
  repository on `claude/coordinator-v1-solver-supervision-6qyr9d`.
- Built a pnpm/TypeScript workspace: `packages/contracts` (+ deterministic
  codegen), `packages/global-state` (Event Log, projections state, clock,
  Deferred), `services/state-projector` (deterministic fold + live projector),
  `packages/execution-ports` (ingress seam, honest-blocking backends,
  provider-neutral model registry/port/adapters, solver task package + ports),
  `packages/context-builder`, `services/coordinator` (authorization, model
  allocation, resource validation + ledger, leases/fencing, scheduler, reconciler,
  supervisor, dispatcher, facade), `runtimes/solver`, `apps/coordinator-service`.
- Implemented capabilities A (production Solver integration), B (per-task model
  allocation), C (typed resource claims), D (supervised bounded fair concurrency),
  E (real coordinated barrier), plus crash & idempotency semantics.
- Added 45 deterministic tests (no sleeps) covering all 26 required regressions
  plus honest-blocking, model conformance, event-log authority/idempotency and
  projection determinism.
- Verification gates all green (typecheck, contract type-tests, codegen:check,
  lint, format:check, full Vitest, model conformance, `git diff --check`, `pnpm
audit --audit-level high`, secret scan, provider/import scan, xlayer-hash,
  main-unchanged, scope).
- Bumped dev toolchain (Vitest 3.2.7; pnpm overrides for vite ≥6.4.3 / esbuild
  ≥0.25) to clear all high/critical dev-only advisories. Node in this environment
  is 22.22.2 (task requested 24.19.0; not installed).

### Honest implemented / partial / not-built report

- **Implemented:** A, B, C, D, E and crash/idempotency semantics, with the honest
  exactly-once boundary documented in ADR-0017.
- **Partial / by design blocked:** Browser Runtime, Attack Machine and real model
  providers are unavailable external dependencies that block honestly.
- **Not built (keeps v1 IN_PROGRESS):** Validator orchestration, rich target
  knowledge, full chain planning, strong stopping.

Stopped for independent Codex review. Not merged. Task 3 not started.
