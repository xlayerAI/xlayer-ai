# XLayer Offensive AI Architecture

## Design objective

Build a continuous, event-driven system that can reason about an explicitly authorized target, decompose goals into small tasks, execute those tasks inside isolated workers, and update shared state only from observed evidence.

The architecture must treat scope as an invariant, not as a prompt instruction.

## Four planes

### 1. Authorization plane

Responsibilities:

- immutable engagement identity and target inventory;
- exact host, port, protocol, time-window, credential, and technique policy;
- request/concurrency/resource budgets;
- tenant isolation and approval records;
- fail-closed checks before every dispatch and redirect/navigation boundary.

The current `ScopeEngine` is the first executable component of this plane.

### 2. Reasoning plane

Target components:

- **Central Reasoning Coordinator:** owns the global objective, prioritization, uncertainty, and stopping conditions;
- **Context Builder:** retrieves the minimum relevant graph state, observations, and policy context;
- **Planner:** produces typed hypotheses and proposed tasks, never raw unrestricted commands;
- **Verifier:** checks whether evidence supports or falsifies a hypothesis;
- **Summarizer:** compresses completed trajectories without deleting provenance.

Models propose. Deterministic policy code authorizes. Sandboxed workers execute.

### 3. Execution plane

Target workers are ephemeral and capability-specific:

- HTTP metadata and request-differential worker;
- browser/CDP observation worker;
- API workflow worker;
- cloud/IAM configuration worker;
- code and artifact analysis worker;
- controlled proof worker for non-destructive validation.

Each worker receives a narrow typed task, short-lived credentials, a policy token, resource limits, and an output schema. Workers do not own the global plan.

### 4. Evidence plane

Target components:

- NATS JetStream for durable events;
- object storage for response bodies, screenshots, traces, and generated artifacts;
- graph store for entities, relationships, hypotheses, privileges, sessions, and state transitions;
- append-only audit log for replay and incident review;
- evidence-to-finding compiler with explicit confidence and remediation links.

## Event loop

```mermaid
sequenceDiagram
    participant P as Policy engine
    participant C as Coordinator
    participant W as Ephemeral worker
    participant G as Evidence graph
    C->>P: Proposed typed task
    P-->>C: Allow or deny + budget
    C->>W: Scoped task capability
    W-->>G: Observation + artifact references
    G-->>C: Updated evidence context
    C->>C: Revise hypotheses and priorities
```

## Core schemas

Planned task schema:

- engagement ID and task ID;
- parent hypothesis and expected information gain;
- normalized target and capability name;
- bounded inputs and request budget;
- required sandbox and credential reference;
- success/failure evidence predicates;
- timeout, retry, and cleanup policy.

Planned observation schema:

- worker/version and exact inputs;
- timestamps and request count;
- response metadata and content-addressed artifact references;
- structured state delta;
- confidence and collection errors;
- policy decision IDs for complete lineage.

## State model

The graph should distinguish facts from hypotheses:

- **Facts:** directly observed status codes, routes, roles, identifiers, resources, cookies, claims, and state transitions.
- **Hypotheses:** testable statements with prior confidence, supporting/contradicting evidence, cost, and risk.
- **Capabilities:** actions currently available to a session, credential, principal, or worker.
- **Findings:** verified security impact linked to reproducible evidence and remediation.

No finding should be created from a banner, version string, model assertion, or unverified pattern alone.

## Isolation target

Production worker execution should use one micro-VM or equally strong sandbox per task, with:

- read-only base image;
- ephemeral writable layer;
- egress proxy enforcing the exact scope policy;
- CPU, memory, time, request, and storage limits;
- no host socket, cloud metadata, or control-plane network access;
- short-lived scoped secrets;
- deterministic cleanup and artifact export.

## Current-to-target migration

| Current | Target |
| --- | --- |
| In-process event bus | NATS JetStream with durable consumers |
| Python coordinator loop | Python reasoning service + Go scheduler/workers |
| JSON scope file | Signed engagement policy and capability tokens |
| Local event history | Append-only audit store + graph memory |
| Single HEAD worker | Sandboxed typed worker catalog |
| Rule-based dispatch | Post-trained planner behind policy and verification gates |

## Non-negotiable invariants

1. No target action without a successful deterministic scope decision.
2. Redirects, DNS changes, browser navigation, and discovered assets require re-validation.
3. Model output is untrusted input.
4. Workers cannot grant themselves new capabilities.
5. Every finding must link to reproducible evidence.
6. Destructive impact is not required to prove security impact.
7. Budgets and stopping conditions are enforced outside the model.
