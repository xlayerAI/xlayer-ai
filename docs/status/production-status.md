# Production Status — Coordinator Service

**Status: IN_PROGRESS (not production-complete).**

## What runs today

`apps/coordinator-service` composes a runnable Coordinator: contracts, the Event
Log + projector, the provider-neutral model registries, the ephemeral Solver
runtime, and the Coordinator itself. `composeCoordinatorService()` returns a live
service; `defaultMissionPolicy()` supplies a provider-neutral policy envelope.

The **default product path fails closed**: with no provider bound and no
`XLAYER_MODEL_CREDENTIAL` configured, each profile binds to an
`EnvConfiguredRemoteProvider` that reports itself unavailable, so a dispatched
Solver blocks honestly (`BACKEND_UNAVAILABLE`) and the task moves to a recoverable
BLOCKED state rather than fabricating success. There is no mock-only product path;
test doubles (`ControlledProvider`, capturing/failing factories) implement the same
production interfaces and are injected only in tests.

## External dependencies (unavailable, block honestly)

- **Browser Runtime** — `UnavailableBrowserRuntime`; every call throws
  `BackendUnavailableError('browser-runtime')`.
- **Attack Machine** — `UnavailableAttackMachine`; every call throws
  `BackendUnavailableError('attack-machine')`.
- **Model providers** — no vendor is wired; a real client is injected into
  `EnvConfiguredRemoteProvider` in production and is absent here.

A task that requires any unavailable backend surfaces an honest
`SolverFailure(blockReason = BACKEND_UNAVAILABLE)`, which the Coordinator turns
into a recoverable `TaskBlocked` — never a fabricated mission success.

## Toolchain

Node 22.22.2 (task requested 24.19.0; not installed here), pnpm 10.33.0,
TypeScript 5.9, Vitest 3. `pnpm audit --audit-level high` is clean.

## Open before production

Validator orchestration, rich target knowledge, chain planning, strong stopping,
and real Browser/Attack Machine integrations remain unbuilt (see
`coordinator-v1-completion.md`).
