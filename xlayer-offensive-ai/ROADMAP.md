# Roadmap

## Completed engineering contracts

- [x] Scope policy and fail-closed validation
- [x] Event bus and coordinator lifecycle
- [x] Typed worker interface
- [x] Non-destructive HTTP metadata worker
- [x] CLI, local example, tests, and CI
- [x] Architecture and model post-training plan
- [x] Persistent Coordinator decisions and Global View snapshots
- [x] Separate Asset Graph and Exploration Graph memory contracts
- [x] Ephemeral Solver task, result, and retirement lifecycle
- [x] Per-task micro-VM lease and validated state machine
- [x] Steerable Browser context, capture, state-delta, and replay contracts
- [x] Single, dual, and role-policy model routing with runtime fallback
- [x] Attack Machine request/result contracts linked to authorization decisions
- [x] Independent evidence, verdict, Finding, and proof-gate contracts

## Next — Durable state and reproducible evaluation

- [ ] Versioned task/observation JSON schemas
- [ ] SQLite event store and deterministic replay
- [ ] Lab registry with reset hooks
- [ ] Evaluation runner and metric reports
- [ ] Dataset manifest, provenance, licensing, and secret scanning
- [ ] Persist and recover Coordinator Global View snapshots
- [ ] Version every public task, event, evidence, and state-delta schema

## Next — Event transport, graph storage, and scheduling

- [ ] NATS JetStream adapter
- [ ] Evidence graph with fact/hypothesis separation
- [ ] Priority and information-gain scheduler
- [ ] Request/concurrency budgets per engagement and worker
- [ ] Artifact store with content hashes
- [ ] Optimistic graph-revision checks and contradiction events
- [ ] Distributed task reservation, lease renewal, and recovery

## Next — Isolated execution and browser runtime

- [ ] Per-task micro-VM runner
- [ ] Scope-enforcing egress proxy
- [ ] Browser/CDP observation worker
- [ ] API workflow worker
- [ ] Cloud configuration worker
- [ ] Worker capability tokens and short-lived secrets
- [ ] Attack Machine scheduler and just-in-time tool build service
- [ ] Custom Chromium runtime using direct CDP
- [ ] Identity-isolated browser contexts and deterministic replay traces

## Next — Adaptive reasoning and model operations

- [ ] Synthetic trajectory generator
- [ ] SFT dataset for state, hypotheses, tasks, and evidence
- [ ] Preference dataset for safe, efficient next-action selection
- [ ] Held-out lab evaluation suite
- [ ] Calibrated stopping and false-positive analysis
- [ ] Planner/reasoner/executor/validator routing telemetry
- [ ] Runtime model-switch evaluation and state-transfer tests
- [ ] Failure-driven mutation and multi-step capability-path planning

## Next — Independent validation and enterprise delivery

- [ ] Non-destructive proof policies
- [ ] Evidence-to-finding compiler
- [ ] Human review queue and replay UI
- [ ] Multi-tenant authorization and audit controls
- [ ] Pilot only on explicitly authorized lab/customer environments
- [ ] Independent replay workers with separate execution identities
- [ ] Continuous remediation verification and regression retesting
