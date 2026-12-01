# Dual Graph Memory

XLayer separates durable facts about the authorized target from temporary search state.

## Asset Graph

The Asset Graph stores evidence-backed entities and relationships: hosts, services, routes,
API operations, resources, principals, roles, sessions, tenants, privileges, and observed state
transitions. Material facts reference collected evidence and provenance.

## Exploration Graph

The Exploration Graph stores how the system is investigating: hypotheses, task dependencies,
Solver work, failures, contradictions, mutation branches, validation attempts, priorities, and
cost estimates.

Rejected hypotheses remain useful negative evidence. They are not promoted into the Asset Graph.

## Cross-graph rules

- Exploration nodes may reference Asset Graph entities.
- Hypotheses never overwrite observed facts.
- Evidence must exist before an Asset Graph entity can cite it.
- A validated state delta may promote a new fact into the Asset Graph.
- Separate revision counters let the Coordinator detect exactly which view changed.

The repository includes both an in-memory contract and a durable SQLite adapter. The SQLite store
uses independent per-mission Asset and Exploration revisions, rejects stale optimistic writes,
requires referenced evidence and assets to exist, and records contradiction history separately
from durable facts. A future distributed graph adapter must preserve the same semantics.
