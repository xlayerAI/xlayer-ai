# Coordinator v1 — Codex Review Handoff (Task 2)

This change is ready for **independent Codex review**. It is **not merged** and
Task 3 has **not** been started.

## Prerequisite-gate outcome (read first)

The Task 2 prerequisite gate could not be satisfied as written: the pinned branch
`codex/goal-coordinator-v1-completion`, starting HEAD `66ac5891…`, `main`
`9ae3e09…`, and the three protected `xlayer/**` hashes **do not exist** in this
repository (`xlayerAI/xlayer-ai`, whose full history is three commits containing
only `xlayer AI -LLM/` and `xlayer-ai-website/`). The gate failure was reported
and the founder authorized a **greenfield** build. Development is on
`claude/coordinator-v1-solver-supervision-6qyr9d`; `main` is unchanged.

## What to review

- **Architecture:** `docs/coordinator/ARCHITECTURE.md`
- **Honest boundary / ADR:** `docs/adr/ADR-0017-supervised-solver-and-barrier.md`
- **Completion matrix (IN_PROGRESS):** `docs/status/coordinator-v1-completion.md`
- **Integrity checklist:** `docs/status/coordinator-production-integrity.md`
- **Core code:** `services/coordinator/src`, `services/state-projector/src`,
  `packages/global-state/src`, `packages/execution-ports/src`,
  `runtimes/solver/src`, `apps/coordinator-service/src`, `packages/contracts/src`
- **Tests:** `tests/acceptance/persistent-pentest-manager`,
  `tests/model-conformance`, `tests/unit`

## How to verify locally

```
pnpm install
pnpm run typecheck
pnpm run contract:type-tests
pnpm run codegen:check
pnpm run lint
pnpm run format:check
pnpm test                 # full Vitest (45 tests)
pnpm run test:model-conformance
git diff --check
pnpm audit --audit-level high
node scripts/scan-secrets.mjs
node scripts/scan-provider-branches.mjs
node scripts/verify-xlayer-hashes.mjs
node scripts/verify-main.mjs
node scripts/verify-scope.mjs
```

All of the above pass. See `coordinator-production-integrity.md` for the exact
report.

## Focus areas for the reviewer

1. **Fenced acceptance & idempotency** — confirm no path admits two durable
   results for one lease; confirm the honest exactly-once boundary in ADR-0017.
2. **Non-blocking reconciliation** — confirm no mission lock is held across a
   Solver await and that `settle()` is a deterministic microtask drain, not a
   timed sleep.
3. **Barrier** — confirm it is a genuine rendezvous (all grants committed before
   any participant runs; single release; whole-cohort abort on pre-release
   failure).
4. **Provider neutrality** — confirm no provider-specific branch in domain code.
5. **Honest blocking** — confirm no fabricated success when a backend is
   unavailable.

## Explicitly out of scope (not built)

Validator orchestration, rich target knowledge, chain planning, strong stopping,
and real Browser/Attack Machine backends. Coordinator v1 stays **IN_PROGRESS**.
