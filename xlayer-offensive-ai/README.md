# XLayer Continuous Offensive AI

> Continuous, event-driven autonomous security testing for explicitly authorized enterprise
> environments.

XLayer is designed to behave like an adaptive security research system rather than a fixed
scanner pipeline. A Persistent Coordinator maintains the global engagement view, generates and
revises hypotheses, deploys task-specific ephemeral Solvers, sends bounded experiments to
isolated Attack Machines, observes modern applications through a direct-CDP Steerable Browser,
and requires independent reproduction before a candidate becomes a Finding.

**Core rule: NO EXPLOIT = NO REPORT.**

## Architecture

```mermaid
flowchart TD
    A["Authorized engagement"] --> B["Deterministic authorization boundary"]
    B --> C["Persistent Coordinator + Global View"]
    C --> D["Dual Graph Memory"]
    C --> E["Dynamic Solver swarm"]
    C --> F["Model Router"]
    E --> G["Per-task Attack Machine"]
    G --> H["Disposable micro-VM"]
    E --> I["Steerable CDP Browser"]
    H --> J["Evidence + state delta"]
    I --> J
    J --> D
    D --> C
    J --> K["Independent Validator"]
    K -->|reproduced| L["Finding + remediation + retest"]
    K -->|rejected or incomplete| C
    B -->|deny| M["Audit event; no execution"]
```

## Operating model

There are no mandatory recon, scan, exploit, and report phases. Events change the next action.
A new route, identity, privilege, browser state, failed experiment, contradictory observation,
or validation result can reprioritize the graph and create a different Solver swarm.

1. The Coordinator reads the current mission, graphs, budgets, active work, and evidence.
2. It forms or revises hypotheses and ranks the most useful next investigation.
3. It creates narrow Solver tasks with capability and evidence contracts.
4. Deterministic policy code authorizes or denies each task.
5. Authorized work runs inside a disposable Attack Machine or isolated browser context.
6. Observations update the Exploration Graph; validated facts update the Asset Graph.
7. Failure changes strategy, parameters, context, model route, or task decomposition.
8. Candidate impact is independently replayed.
9. Only reproduced impact passes the Finding gate.

## Core components

### Persistent Coordinator

The [Coordinator](src/xlayer_offensive_ai/coordinator/README.md) is the long-lived reasoning and
control layer. Its Global View joins mission state, graph revisions, hypotheses, active Solvers,
micro-VM leases, browser contexts, model assignments, budgets, and the validation queue.

It can spawn or retire Solvers, provision execution, switch model routes, request validation,
replan after new evidence, pause, or stop. Models may propose decisions; deterministic control
code decides whether those decisions are allowed.

### Ephemeral Solver swarm

[Solvers](src/xlayer_offensive_ai/solvers/README.md) are generated for the task that exists now.
They are not permanent vulnerability-class agents. Each receives one objective, a parent
hypothesis, minimum relevant context, one or more named capabilities, evidence predicates, and
strict action, time, and artifact budgets.

Independent hypotheses can run in parallel. Completed, blocked, or disproved Solvers are retired,
while their structured results remain available to the Coordinator.

### Attack Machine and micro-VM isolation

The [Attack Machine](src/xlayer_offensive_ai/attack_machine/README.md) is the controlled execution
boundary. It accepts typed requests that reference an authorization decision, Solver task,
micro-VM lease, capability, and versioned experiment.

The [micro-VM lifecycle](src/xlayer_offensive_ai/microvm/README.md) is designed around one
disposable environment per task:

`requested -> provisioning -> ready -> busy -> sealed -> destroyed`

Production execution requires constrained egress, short-lived credentials, resource limits,
complete artifact capture, sealing before export, and deterministic teardown.

### XLayer Steerable Browser

The [Steerable Browser](src/xlayer_offensive_ai/browser/README.md) is an AI-native Chromium runtime
controlled through direct Chrome DevTools Protocol. It is intended to observe and reproduce the
state machines that isolated HTTP requests miss: authentication redirects, DOM transitions,
cookies, storage, service workers, API calls, tenant selection, roles, and background activity.

The design includes isolated identity contexts, network and runtime telemetry, route and schema
mapping, controlled request replay, before-and-after state diffs, screenshots, traces, and
deterministic validation packages. Every new origin, redirect, navigation, and replay target must
pass authorization again.

### Dual Graph Memory

[Dual Graph Memory](src/xlayer_offensive_ai/graphs/README.md) deliberately separates two forms of
state:

- **Asset Graph:** durable, evidence-backed facts about hosts, routes, resources, identities,
  sessions, tenants, roles, privileges, and observed state transitions.
- **Exploration Graph:** live hypotheses, dependencies, Solver work, failures, contradictions,
  mutation branches, validation attempts, priorities, and expected information gain.

Rejected hypotheses remain useful negative evidence without contaminating durable target facts.

### Model Router

The [Model Router](src/xlayer_offensive_ai/model_routing/README.md) keeps model choice independent
from orchestration. XLayer can use:

| Mode | Topology |
| --- | --- |
| Single | One compatible model serves all cognitive roles |
| Dual | One model plans and reasons; another handles execution-facing tasks |
| Role policy | Planner, reasoner, executor, validator-reviewer, and summarizer use independent assignments |

Routes are filtered by role, capability, context window, tool support, and enabled state. Runtime
switching transfers typed mission and evidence context rather than hidden conversation history.

### Independent validation

The [Validation Gate](src/xlayer_offensive_ai/validation/README.md) requires a candidate to carry
the affected target and identity, exact input references, before-and-after state, demonstrated
impact, root cause, remediation, and replay trace.

A separate validation run returns `reproduced`, `rejected`, or `incomplete`. Only `reproduced`
with validator-owned evidence can compile into a Finding.

## Continuous execution versus fixed automation

| Fixed automation | XLayer architecture |
| --- | --- |
| Predefined phases | Events continuously determine the next action |
| Permanent role agents | Task-specific ephemeral Solvers |
| Local worker view | Coordinator-owned Global View |
| Tool output treated as truth | Evidence changes graphs and hypotheses |
| Static test sequence | Failure-driven mutation and replanning |
| One model configuration | Single, dual, or role-policy routing |
| Shared long-lived host | Disposable per-task Attack Machine |
| Browser as page automation | Browser as an instrumented application runtime |
| One mixed graph | Separate Asset and Exploration graphs |
| Signature-based finding | Independently reproduced impact |

## Authorization boundary

XLayer is only for systems covered by explicit written authorization. The production boundary is
designed around:

1. signed engagement identity and immutable target inventory;
2. exact host, service, protocol, credential, time-window, and customer-policy constraints;
3. authorization before dispatch and again at DNS, redirect, navigation, and discovered-asset
   boundaries;
4. execution inside disposable sandboxes with constrained egress;
5. append-only lineage for proposed, allowed, denied, and executed actions;
6. immediate denial when authorization cannot be proven.

Authorization is enforced outside the model.

## Implemented in this repository

This repository is an active engineering prototype. It clearly separates executable contracts
from production integrations that remain under development.

| Area | Present now | Production target |
| --- | --- | --- |
| Authorization | JSON scope policy, fail-closed URL/IP checks, request budget | Signed policies, capability tokens, tenant controls |
| Events | Async in-process event bus and lifecycle events | NATS JetStream, durable consumers, replay |
| Coordinator | Deterministic orchestration and Global View contract | Persistent model-driven planning and scheduling |
| Graphs | In-memory Asset/Exploration separation and revision tracking | Durable distributed graph and artifact linkage |
| Solvers | Typed task/result envelopes and retirement lifecycle | Dynamic parallel agent processes |
| Attack Machine | Authorized request/result contracts | Scheduler, JIT tools, execution and artifact services |
| Micro-VM | Validated lease and lifecycle state machine | Strong isolation backend and scoped egress |
| Browser | Typed context, capture, state-delta, and replay contracts | Custom Chromium/direct-CDP runtime |
| Model routing | Role/capability routing, fallback, and runtime switch | Health, quality, latency, cost, and residency routing |
| Validation | Evidence bundle, verdict, Finding, and proof gate | Independent replay service and continuous retest |

## Repository layout

```text
xlayer-offensive-ai/
├── src/xlayer_offensive_ai/
│   ├── coordinator/       # Persistent Coordinator and Global View
│   ├── graphs/            # Asset Graph, Exploration Graph, DualGraphMemory
│   ├── solvers/           # Ephemeral task and lifecycle contracts
│   ├── attack_machine/    # Isolated execution request/result contracts
│   ├── microvm/           # Per-task lease and lifecycle
│   ├── browser/           # Direct-CDP browser state contracts
│   ├── model_routing/     # Single, dual, role-policy, switching, fallback
│   ├── validation/        # Independent replay verdict and Finding gate
│   ├── workers/           # Current non-destructive worker interface
│   ├── orchestrator.py    # Current deterministic event loop
│   ├── scope.py           # Fail-closed authorization engine
│   └── event_bus.py       # Current async event transport
├── tests/                 # Authorization and architecture-contract tests
├── docs/                  # Detailed architecture and model plan
└── examples/              # Local-only scope and demo server
```

## Run the current implementation

Requires Python 3.12 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
ruff check .
pytest
```

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
ruff check .
pytest
```

### Local authorization demo

Terminal 1:

```bash
python examples/demo_server.py
```

Terminal 2:

```bash
xlayer-offensive run \
  --scope examples/local-lab.scope.json \
  --target http://127.0.0.1:8000
```

The demo is deliberately limited to a local server. It emits lifecycle and observation events
and does not implement the production execution capabilities described above.

## Engineering documents

- [System architecture](docs/ARCHITECTURE.md)
- [Engineering roadmap](ROADMAP.md)
- [Model post-training plan](docs/MODEL_POST_TRAINING.md)
- [Security policy](SECURITY.md)

## Responsible use

Use XLayer only on systems you own or have explicit written permission to test. Users are
responsible for engagement contracts, program rules, laws, platform policies, data handling, and
disclosure requirements.

## Founder

XLayer AI was founded in New York City by **Sandesh Poudel**.
