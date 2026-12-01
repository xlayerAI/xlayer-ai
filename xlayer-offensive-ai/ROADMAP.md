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

- [x] Versioned event, command, and observation JSON schemas
- [x] SQLite event store and deterministic replay
- [x] Lab registry with reset hooks
- [x] Evaluation runner and metric reports
- [x] Dataset manifest, provenance, licensing, integrity, and secret scanning
- [x] Persist and recover Coordinator mission projection snapshots
- [x] Fail closed on unsupported public schema versions

## Next — Event transport, graph storage, and scheduling

- [ ] NATS JetStream adapter
- [x] Durable evidence graph with fact/hypothesis separation
- [x] Priority and information-gain scheduler
- [x] Atomic multi-resource budget reservations
- [x] Artifact store with content hashes and verified reads
- [x] Optimistic graph-revision checks and contradiction events
- [x] Local task reservation, lease renewal, expiry, and recovery contract
- [x] Concurrent ephemeral Solver supervisor with timeout and guaranteed retirement
- [ ] Distributed task reservation, lease renewal, and recovery adapter

## Next — Isolated execution and browser runtime

- [ ] Per-task micro-VM runner
- [ ] Scope-enforcing egress proxy
- [x] Fail-closed execution gateway for scope, lease, revision, and budget checks
- [x] Direct-CDP WebSocket transport and isolated browser observation runtime
- [ ] API workflow worker
- [ ] Cloud configuration worker
- [x] Short-lived signed worker capability tokens
- [ ] Short-lived secret broker and delivery channel
- [ ] Attack Machine scheduler and just-in-time tool build service
- [ ] Custom Chromium runtime using direct CDP
- [x] Identity-isolated browser contexts and deterministic replay artifacts

## Next — Adaptive reasoning and model operations

- [ ] Synthetic trajectory generator
- [ ] SFT dataset for state, hypotheses, tasks, and evidence
- [ ] Preference dataset for safe, efficient next-action selection
- [ ] Held-out lab evaluation suite
- [ ] Calibrated stopping and false-positive analysis
- [x] Planner/reasoner/executor/validator routing telemetry and circuit breaker
- [ ] Runtime model-switch evaluation and state-transfer tests
- [ ] Failure-driven mutation and multi-step capability-path planning

## Next — Independent validation and enterprise delivery

- [ ] Non-destructive proof policies
- [ ] Evidence-to-finding compiler
- [ ] Human review queue and replay UI
- [ ] Multi-tenant authorization and audit controls
- [ ] Pilot only on explicitly authorized lab/customer environments
- [x] Local independent validation runtime with separate execution identities
- [ ] Distributed independent replay workers
- [ ] Continuous remediation verification and regression retesting
