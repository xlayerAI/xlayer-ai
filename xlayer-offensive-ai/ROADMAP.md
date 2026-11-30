# Roadmap

## Milestone 0 — Control-plane seed (current)

- [x] Scope policy and fail-closed validation
- [x] Event bus and coordinator lifecycle
- [x] Typed worker interface
- [x] Non-destructive HTTP metadata worker
- [x] CLI, local example, tests, and CI
- [x] Architecture and model post-training plan

## Milestone 1 — Reproducible research harness

- [ ] Versioned task/observation JSON schemas
- [ ] SQLite event store and deterministic replay
- [ ] Lab registry with reset hooks
- [ ] Evaluation runner and metric reports
- [ ] Dataset manifest, provenance, licensing, and secret scanning

## Milestone 2 — State and scheduling

- [ ] NATS JetStream adapter
- [ ] Evidence graph with fact/hypothesis separation
- [ ] Priority and information-gain scheduler
- [ ] Request/concurrency budgets per engagement and worker
- [ ] Artifact store with content hashes

## Milestone 3 — Isolated workers

- [ ] Per-task micro-VM runner
- [ ] Scope-enforcing egress proxy
- [ ] Browser/CDP observation worker
- [ ] API workflow worker
- [ ] Cloud configuration worker
- [ ] Worker capability tokens and short-lived secrets

## Milestone 4 — Model post-training

- [ ] Synthetic trajectory generator
- [ ] SFT dataset for state, hypotheses, tasks, and evidence
- [ ] Preference dataset for safe, efficient next-action selection
- [ ] Held-out lab evaluation suite
- [ ] Calibrated stopping and false-positive analysis

## Milestone 5 — Controlled validation

- [ ] Non-destructive proof policies
- [ ] Evidence-to-finding compiler
- [ ] Human review queue and replay UI
- [ ] Multi-tenant authorization and audit controls
- [ ] Pilot only on explicitly authorized lab/customer environments
