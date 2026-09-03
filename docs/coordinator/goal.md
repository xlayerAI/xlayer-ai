# Coordinator v1 — Goal

Evolve the existing **Coordinator** in place into a production control plane that
supervises **Ephemeral Solvers**: one mission can run multiple independent Solver
tasks concurrently, within strict limits, while preserving leases, resource
isolation, fencing, cancellation, crash recovery and Coordinator-only durable
authority.

The LLM decides strategy, decomposition, priority, specialization and model
choice. Deterministic code enforces only authority, scope, schema, evidence,
freshness, leases, fencing, idempotency, resource constraints and validation
relationships. Durable truth is the Event Log plus canonical projections. Missing
external backends block honestly; mission success is never fabricated.

Coordinator v1 is **IN_PROGRESS**. It is not complete until Validator
orchestration, rich target knowledge, full chain planning and strong stopping are
genuinely closed — none of which are in Task 2's scope.
