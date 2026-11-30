# Persistent Coordinator

The Persistent Coordinator is XLayer's long-lived reasoning and control layer. It owns the
engagement objective and continuously decides what the system should investigate, execute,
validate, pause, or stop.

## Global View

The Coordinator Global View joins the state that no individual Solver should own:

- mission and engagement identity;
- Asset Graph and Exploration Graph revisions;
- unresolved hypotheses and dependency paths;
- active and retired Solver work;
- Attack Machine and micro-VM leases;
- browser contexts, identities, and session state;
- model assignments and runtime switches;
- request, time, concurrency, and artifact budgets;
- candidates waiting for independent validation.

The current package provides typed decisions, immutable snapshots, monotonic graph revisions,
and lifecycle bookkeeping. A production Coordinator will persist this state, consume durable
events, rank expected information gain, and recover deterministically after process failure.

## Decision contract

Coordinator decisions are explicit records rather than hidden model side effects. Supported
decision classes include spawning or retiring a Solver, provisioning an Attack Machine, routing
a model, requesting validation, replanning, and stopping.

Models may propose decisions. Deterministic policy code authorizes them. Execution services
perform them. Evidence updates the Global View.

## Invariants

1. The Coordinator cannot expand engagement authorization.
2. A Solver receives only the context and capabilities required for its task.
3. Graph revisions never move backwards.
4. Model switching transfers typed state, not hidden conversation history.
5. A candidate becomes a Finding only through the independent proof gate.
