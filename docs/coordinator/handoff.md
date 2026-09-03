# Coordinator v1 — Handoff

See `docs/status/coordinator-v1-codex-handoff.md` for the full review handoff and
`docs/status/coordinator-production-integrity.md` for the gate report.

## State

- Branch: `claude/coordinator-v1-solver-supervision-6qyr9d` (greenfield; see the
  prerequisite-gate note in the codex handoff).
- `main` unchanged at `d783da7…`.
- Coordinator v1 status: **IN_PROGRESS**.
- Not merged; Task 3 not started; awaiting independent Codex review.

## Entry points

- `apps/coordinator-service` → `composeCoordinatorService()` / `defaultMissionPolicy()`.
- `services/coordinator` → `Coordinator` facade (`openMission`, `submitDraft`,
  `declareBarrier`, `reconcile`, `settle`, `cancelMission`, `shutdown`).
- Contracts: `packages/contracts` (regenerate with `pnpm codegen`).

## Next (future tasks, not this one)

Validator orchestration, rich target knowledge, chain planning, strong stopping,
and real Browser/Attack Machine integration.
