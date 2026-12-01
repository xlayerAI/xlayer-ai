# XLayer Continuous Offensive AI Architecture

## Durable control-plane implementation

The executable control plane uses versioned event, command, and observation envelopes. Mission
events are appended atomically to a SQLite log with a sequence scoped to each mission. Stable
idempotency keys turn delivery retries into no-ops and reject attempts to reuse the same key for
different content.

The Persistent Coordinator reduces those ordered events into one mission projection. Periodic
snapshots include the applied sequence and a SHA-256 hash of canonical state. Recovery verifies the
snapshot, applies the remaining event tail, and refuses unknown schemas, unsupported event kinds,
non-contiguous sequences, revision rollback, or budget underflow.

The same log can be fully replayed from sequence zero. Full replay and snapshot-plus-tail replay
must yield the same canonical state fingerprint. Immutable artifacts use content-addressed SHA-256
paths and are verified on every read.

Local scheduling primitives rank dependency-ready work by information gain per bounded cost,
reserve multiple budgets atomically, and assign renewable single-owner task leases. Future NATS,
distributed scheduler, graph, and object-storage adapters must preserve these invariants.

## 1. System objective

XLayer is a continuous, event-driven autonomous offensive-security system for explicitly
authorized enterprise environments. It maintains a global engagement view, creates temporary
task-specific agents, executes bounded experiments inside isolated environments, models target
state from evidence, adapts after failure, and independently reproduces impact before reporting.

The architecture is built around three rules:

1. authorization is a deterministic invariant, never a model instruction;
2. observations change state and hypotheses, but do not automatically become Findings;
3. every Finding requires independently reproduced impact.

## 2. System topology

```mermaid
flowchart TD
    A["Signed engagement"] --> B["Authorization plane"]
    B --> C["Persistent Coordinator"]
    C --> D["Coordinator Global View"]
    D --> E["Dual Graph Memory"]
    C --> F["Dynamic task graph"]
    F --> G["Ephemeral Solver swarm"]
    C --> H["Model Router"]
    G --> I["Attack Machine scheduler"]
    I --> J["Per-task micro-VM"]
    G --> K["Steerable CDP Browser"]
    J --> L["Evidence + state delta"]
    K --> L
    L --> E
    E --> D
    D --> C
    L --> M["Independent Validator"]
    M -->|reproduced| N["Finding compiler"]
    M -->|rejected or incomplete| C
    B -->|deny| O["Append-only audit event"]
```

## 3. Persistent Coordinator

The Coordinator is the only long-lived reasoning authority. Solvers, browser contexts, and
Attack Machines are replaceable execution resources.

### Responsibilities

- own the mission objective, success criteria, and stopping conditions;
- maintain the Global View;
- form, rank, split, merge, support, and reject hypotheses;
- generate task-specific Solver work;
- coordinate parallel work and task dependencies;
- allocate request, time, concurrency, model, and artifact budgets;
- select or switch model routes;
- request micro-VM and browser execution;
- interpret observations and state deltas;
- mutate strategy after failure or contradictory evidence;
- construct multi-step capability paths from confirmed state transitions;
- request independent validation;
- compile remediation and schedule retests only after reproduction.

### Global View

The Global View is a typed projection of:

- engagement and mission state;
- Asset Graph and Exploration Graph revisions;
- open and resolved hypotheses;
- active, completed, blocked, disproved, and retired Solver tasks;
- micro-VM leases and Attack Machine status;
- browser contexts, identity references, and replay traces;
- model-role assignments and fallback state;
- remaining budgets and policy decisions;
- evidence bundles, candidate issues, and validation queue.

No individual Solver receives this entire view. The Context Builder selects only the state needed
for the current task.

## 4. Dual Graph Memory

### Asset Graph

The Asset Graph contains durable facts backed by evidence:

- hosts, services, routes, API operations, parameters, schemas, and resources;
- principals, identities, sessions, tenants, roles, and privileges;
- credentials and tokens as secure references, never raw graph values;
- state transitions and capability relationships;
- artifact, collector, timestamp, and policy-decision provenance.

### Exploration Graph

The Exploration Graph contains live search state:

- hypotheses and confidence changes;
- task decomposition and dependency edges;
- Solver lifecycle and model assignment;
- failures, contradictions, blocked paths, and negative evidence;
- mutation branches and alternative strategies;
- expected information gain, cost, risk, and priority;
- validation attempts and verdicts.

### Promotion rule

Exploration state may reference Asset Graph entities, but it cannot overwrite facts. A validated
observation or state delta is promoted through an explicit evidence-backed update. Rejected
hypotheses remain in the Exploration Graph to prevent duplicate work.

## 5. Ephemeral Solver swarm

A Solver exists only for one bounded objective. It receives:

- task and parent hypothesis IDs;
- a named capability set;
- minimum graph and artifact references;
- authorization and credential references;
- success, failure, and evidence predicates;
- action, request, time, concurrency, and artifact budgets;
- required isolation and cleanup policy.

Solvers may reason, generate test logic, prepare controlled experiments, request execution,
interpret observations, and return structured state deltas. They cannot expand scope, create a
Finding, modify durable facts without evidence, or grant themselves new capabilities.

### Lifecycle

```mermaid
stateDiagram-v2
    [*] --> Requested
    Requested --> Active
    Active --> Completed
    Active --> Blocked
    Active --> Disproved
    Completed --> Retired
    Blocked --> Retired
    Disproved --> Retired
    Retired --> [*]
```

## 6. Model Router

Model routing is provider-neutral. Supported deployment modes are:

- **single:** one compatible model handles all cognitive roles;
- **dual:** one model handles global planning/reasoning and another handles execution-facing work;
- **role policy:** planner, reasoner, executor, validator-reviewer, and summarizer are assigned
  independently.

Selection filters include role, capability, context window, tool support, enabled state, and
ordered fallbacks. Production routing will also consider health, latency, quality, cost, data
residency, and provider availability.

Runtime switching transfers typed graph, evidence, task, and budget context. Hidden model
conversation state is not a system of record.

## 7. Attack Machine

The Attack Machine is the execution boundary between a Solver proposal and a target-facing
experiment.

### Execution request

- request and Solver task IDs;
- successful authorization decision ID;
- micro-VM lease ID;
- named capability and versioned experiment reference;
- typed parameters and evidence predicates;
- resource and cleanup policy.

### Execution result

- status and exit state;
- artifact and observation references;
- state-delta reference;
- policy and runtime lineage;
- cleanup verification.

The scheduler rejects requests without a valid policy decision or compatible lease.

## 8. Per-task micro-VM isolation

```mermaid
stateDiagram-v2
    [*] --> Requested
    Requested --> Provisioning
    Provisioning --> Ready
    Provisioning --> Destroyed
    Ready --> Busy
    Ready --> Destroyed
    Busy --> Sealed
    Busy --> Destroyed
    Sealed --> Destroyed
    Destroyed --> [*]
```

Production requirements:

- immutable content-addressed image;
- ephemeral writable layer;
- exact CPU, memory, disk, time, and action limits;
- scope-enforcing egress proxy;
- no host socket, cloud metadata, or control-plane access;
- short-lived credentials and capability references;
- complete trace and artifact capture;
- artifact manifest before sealing;
- deterministic teardown.

## 9. XLayer Steerable Browser

The Steerable Browser is a custom Chromium runtime controlled through direct CDP. It provides the
application-state visibility needed for authenticated SPAs and mixed browser/API workflows.

### Target instrumentation

- Target, Browser, Page, Runtime, DOM, Network, Fetch, Storage, Console, Log, and Tracing domains;
- isolated contexts per identity and task;
- DOM, navigation, cookie, storage, service-worker, console, and network capture;
- route, parameter, schema, identity, tenant, and privilege mapping;
- controlled request interception and replay;
- before-and-after state diffs;
- screenshots, traces, bodies, and content-addressed artifacts;
- deterministic replay packages for validation.

Authorization is rechecked at every navigation, redirect, DNS result, discovered origin, and
replay boundary. Browser telemetry creates evidence; it does not bypass the proof gate.

## 10. Continuous event loop

```mermaid
stateDiagram-v2
    [*] --> Observe
    Observe --> Hypothesize
    Hypothesize --> Decompose
    Decompose --> Authorize
    Authorize --> Execute: allowed
    Authorize --> Replan: denied
    Execute --> Evaluate
    Evaluate --> Mutate: failed or insufficient
    Mutate --> Authorize
    Evaluate --> Chain: confirmed new capability
    Chain --> Hypothesize
    Evaluate --> Validate: impact indicated
    Validate --> Report: independently reproduced
    Validate --> Replan: rejected or incomplete
    Report --> Retest
    Retest --> Observe
```

Events include scope decisions, discoveries, state deltas, identity changes, task lifecycle,
budget changes, model-route changes, execution results, evidence capture, validation verdicts,
and retest outcomes. The next action is derived from current state, not a hard-coded phase number.

## 11. Parallelism and consistency

- Independent tasks may run concurrently.
- Task dependencies prevent execution before required evidence exists.
- Each task carries the graph revision used to build its context.
- State deltas are merged through Coordinator-owned rules.
- Conflicting observations create contradiction events rather than silent overwrites.
- Budgets are reserved before dispatch and reconciled after completion.
- Solver retirement and micro-VM destruction are independent but both mandatory.

## 12. Independent validation and Finding compilation

A candidate requires:

- affected target and identity;
- exact input and session references;
- before-and-after state;
- evidence predicates and collected artifacts;
- demonstrated impact;
- root cause and remediation;
- deterministic replay trace.

An independent run returns `reproduced`, `rejected`, or `incomplete`. Only `reproduced` with
validator-owned evidence can compile into a Finding. Rejected and incomplete candidates update
the Exploration Graph and may create new work.

## 13. Authorization plane

The authorization plane owns:

- immutable engagement identity and target inventory;
- exact host, port, protocol, origin, credential, technique, and time-window policy;
- request, action, concurrency, storage, and runtime budgets;
- tenant isolation and approval records;
- checks before dispatch and again at DNS, redirect, navigation, and discovery boundaries;
- append-only lineage for proposed, allowed, denied, and executed work.

An empty or ambiguous policy authorizes nothing. Model output is untrusted input.

## 14. Current implementation map

| Component | Present now | Next production integration |
| --- | --- | --- |
| Authorization | JSON policy, URL/IP validation, budgets | Signed policy, capability tokens, tenant controls |
| Events | Async in-process bus | NATS JetStream, durable replay |
| Coordinator | Deterministic loop, decisions, Global View | Persistent adaptive scheduler and context builder |
| Graphs | In-memory dual graph and revisions | Durable graph store and artifact provenance |
| Solvers | Typed tasks/results and lifecycle | Dynamic processes and distributed scheduling |
| Model Router | Role/capability selection and switching | Health, latency, quality, cost, residency signals |
| Attack Machine | Typed authorized request/result contract | Scheduler, JIT tool service, artifact service |
| Micro-VM | Validated lease lifecycle | Strong isolation backend and egress proxy |
| Browser | Typed context and evidence contracts | Custom Chromium/direct-CDP runtime |
| Validation | Evidence, verdict, Finding, proof gate | Independent replay and continuous retest services |

## 15. Non-negotiable invariants

1. No target-facing action without a successful deterministic scope decision.
2. DNS changes, redirects, navigations, discovered assets, and replay targets require recheck.
3. Models propose; policy code authorizes; isolated runtimes execute.
4. Solvers cannot grant themselves capabilities or write Findings.
5. Durable facts require evidence and provenance.
6. A failed experiment changes state; it is not silently discarded.
7. Budgets and stopping conditions are enforced outside models.
8. Every task ends with explicit Solver retirement and execution cleanup.
9. No independently reproduced impact means no Finding.
