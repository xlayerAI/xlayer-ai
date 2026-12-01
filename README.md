# XLayer AI

> **Continuous autonomous offensive security for explicitly authorized enterprise environments.**

[![Status: Active R&D](https://img.shields.io/badge/status-active%20R%26D-f59e0b)](https://github.com/xlayerAI/xlayer-ai)
[![Python](https://img.shields.io/badge/Python-3.12+-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![Security](https://img.shields.io/badge/use-authorized%20enterprise%20testing-red)](#authorization-boundary)

XLayer AI is a New York City-based cybersecurity startup building a continuous,
event-driven autonomous offensive-security system. It is intended to assess enterprise
systems that XLayer is explicitly authorized to test, inside controlled and isolated
execution environments.

XLayer is not designed as a fixed scanner pipeline. The target system keeps a global view of
the engagement, reasons over live evidence, forms and revises hypotheses, creates task-specific
Solver swarms, executes controlled tests inside disposable Attack Machines, navigates modern
applications through an AI-native CDP browser, chains confirmed state transitions, and
independently validates impact before producing a finding.

**Core rule: NO EXPLOIT = NO REPORT.**

## Product definition

XLayer is designed to operate like an adaptive security research team inside a machine:

- no fixed recon, scan, exploit, report pipeline;
- no permanent list of agents that runs on every target;
- no vulnerability claim from a banner, version string, signature, or model guess;
- continuous decisions driven by the current state of evidence;
- task-specific ephemeral Solver swarms created and retired on demand;
- failure-driven strategy changes and test mutation;
- multi-step exploit-chain reasoning inside the signed engagement scope;
- reproducible, exploit-backed proof before a result becomes a finding.

The autonomy boundary is explicit: no action may escape the customer-authorized target set,
engagement policy, or isolated execution environment.

## System architecture

```mermaid
flowchart TD
    A["Authorized enterprise engagement"] --> B["Authorization boundary"]
    B --> C["Persistent Coordinator"]
    C --> D["Dynamic task graph"]
    D --> E["Ephemeral Solver swarm"]
    E --> F["Isolated Attack Machines"]
    E --> G["XLayer Steerable Browser"]
    F --> H["Dual-graph memory"]
    G --> H
    H --> C
    H --> I["Independent Validator"]
    I -->|reproduced| J["Finding, remediation, retest"]
    I -->|not reproduced| C
    B -->|deny| K["Audit event; no execution"]
```

### Persistent Coordinator

The Coordinator is the long-lived reasoning and control layer. It combines the LLM harness
with deterministic orchestration and maintains the global engagement view.

It owns mission objectives, facts, identities, sessions, privileges, routes, assets,
hypotheses, priorities, attack-path dependencies, Solver creation, parallelism, resource
allocation, retries, mutation, replanning, exploit-chain reasoning, proof gates, remediation,
and retesting.

The Coordinator does not directly trust its own model output. Proposed actions become typed
tasks and must pass authorization and execution controls.

Its Global View indexes the mission, dual graphs, active tasks, Solver swarm, micro-VM leases,
browser contexts, model assignments, budgets, evidence, and validation state. It can create or
retire work, mutate a failed strategy, chain a new capability, change a model route, request
independent proof, or stop.

### Ephemeral Solver agents

Solvers are short-lived, task-specific agents created only when the current state requires
them. There is no permanent SQLi agent, recon phase, or fixed crew that runs on every target.

A Solver receives a narrow objective, the minimum relevant context, an allowed capability set,
evidence predicates, and a resource budget. It can reason about the suspected failure mechanism,
generate or adapt test logic, execute bounded experiments, interpret observations, and return a
structured state delta. When the task is complete, blocked, disproved, or no longer useful, the
Solver is retired.

Several Solvers may run in parallel. Their work is coordinated through shared state rather than
isolated chat transcripts.

### Isolated Attack Machine

The Attack Machine is where authorized tests execute. Each task is intended to receive a
disposable micro-VM or equivalently strong sandbox with an immutable base image, scoped
credentials, constrained egress, resource budgets, just-in-time tooling, complete artifact
capture, and deterministic teardown.

This separates reasoning from execution: a Solver proposes an approach; the Attack Machine
performs the controlled experiment.

The preferred backend is one disposable micro-VM per task with an explicit lifecycle:
requested, provisioning, ready, busy, sealed, and destroyed. Invalid transitions are rejected;
artifacts are exported only after execution is sealed.

### XLayer Steerable Browser

Modern application security cannot be reduced to isolated HTTP requests. XLayer's second
operational eye is an AI-native Chromium runtime controlled through direct Chrome DevTools
Protocol (CDP).

The target design supports authenticated multi-step browser and API workflows; DOM, network,
console, storage, cookie, service-worker, and navigation telemetry; identity and tenant-state
tracking; request interception and replay; screenshots and traces; isolated browser contexts;
and deterministic replay for validation.

The browser is part of the reasoning loop, not a screenshot-only automation tool.

See the [Steerable Browser technical README](xlayer-offensive-ai/src/xlayer_offensive_ai/browser/README.md)
for direct-CDP control, identity isolation, application/API mapping, controlled replay and
mutation, state-diff evidence, and deterministic validation requirements.

## Model routing

XLayer can use one model or several without changing the rest of the architecture.

| Mode | Topology | Best fit |
| --- | --- | --- |
| Single | One model handles all cognitive roles | Simple deployment with one sufficiently capable model |
| Dual | One planning/reasoning model plus one execution model | Strong global reasoning with faster or more tool-capable task execution |
| Role policy | Independent planner, reasoner, executor, validator-reviewer, and summarizer assignments | Provider diversity, controlled experiments, and specialized deployments |

The Model Router filters registered models by role, capabilities, context window, and tool
support. It supports preferred models, runtime role switching, and ordered fallbacks. Model
switching transfers typed graph/evidence context, not hidden conversation state. Independent
exploit replay remains outside the LLM path.

## Dual-graph memory

XLayer separates what is true about the target from how the system is currently exploring it.
Combining both into one graph causes durable evidence to become mixed with temporary reasoning.

### Asset Graph

The Asset Graph is the durable, evidence-backed model of the authorized environment. It stores:

- hosts, services, routes, API operations, and resources;
- identities, sessions, tenants, roles, and privileges;
- observed relationships and state transitions;
- provenance and evidence references for every material fact.

The Asset Graph answers: **What exists, how is it connected, and what has been empirically
observed?**

### Exploration Graph

The Exploration Graph is the Coordinator's live search structure. It stores:

- hypotheses and confidence changes;
- decomposed tasks and dependencies;
- running and retired Solver work;
- observations, failures, contradictions, and blocked paths;
- mutation branches, validation attempts, priorities, costs, and expected information gain.

The Exploration Graph answers: **What have we tried, what did we learn, and what is the best
next action?**

### Cross-graph reasoning

Exploration nodes reference Asset Graph entities, but they do not overwrite durable target facts.
A validated observation can promote a state delta into the Asset Graph. A rejected hypothesis
remains in the Exploration Graph as useful negative evidence. This preserves provenance, avoids
duplicate work, and allows the Coordinator to resume after every ephemeral Solver has retired.

## Continuous event-driven loop

```mermaid
stateDiagram-v2
    [*] --> Observe
    Observe --> Hypothesize
    Hypothesize --> Decompose
    Decompose --> Execute
    Execute --> Evaluate
    Evaluate --> Mutate: failed or insufficient
    Mutate --> Execute
    Evaluate --> Chain: new capability or state
    Chain --> Hypothesize
    Evaluate --> Validate: impact indicated
    Validate --> Report: independently reproduced
    Validate --> Hypothesize: rejected or incomplete
    Report --> Retest
    Retest --> Observe
```

Events, not a fixed phase list, drive the system. A new route, privilege, credential, browser
state, failed test, contradictory observation, or validation result can change priorities and
create a different Solver swarm.

## Fixed automation versus XLayer

| Fixed security automation | XLayer target architecture |
| --- | --- |
| Predefined phases run in order | Events continuously change the next action |
| Permanent role-based agents | Task-specific ephemeral Solvers |
| Tool output is treated as a result | Evidence changes hypotheses and state |
| Each scanner has a local view | Coordinator maintains a global engagement view |
| One payload or rule per check | Failure-driven strategy and test mutation |
| Findings from signatures or banners | Findings require reproduced exploit proof |
| Single-step vulnerability output | Multi-step capability and exploit-chain reasoning |
| Long-lived shared execution host | Disposable isolated Attack Machine per task |
| Browser as page automation | Browser as instrumented application runtime |
| One mixed knowledge graph | Separate Asset and Exploration graphs with evidence links |

## Independent exploit validation

Detection is not the completion condition. A candidate issue must be replayed by an independent
Validator using recorded preconditions, exact test inputs, session state, and evidence
predicates.

A finding requires an exact request or browser sequence, before-and-after state, affected
identity or boundary, captured evidence, demonstrated impact, root-cause remediation, and a
retest path. Unsupported patterns remain hypotheses, not findings.

## Authorization boundary

XLayer is only for systems covered by explicit enterprise authorization. The intended production
boundary consists of:

1. a signed engagement identity and immutable target inventory;
2. exact host, service, protocol, credential, time-window, and customer-policy constraints;
3. authorization checks before dispatch and again at redirect, DNS, navigation, and
   discovered-asset boundaries;
4. execution inside disposable sandboxes with constrained egress;
5. append-only audit lineage for every proposed, allowed, denied, and executed action;
6. immediate denial when authorization cannot be proven.

Authorization is enforced by deterministic control-plane code, not by an LLM prompt.

## Repository status

This repository is an **active R&D and engineering snapshot**, not a claim that the complete
production platform is already implemented.

| Area | Present in this repository | Target state |
| --- | --- | --- |
| Authorization | Scope engine, signed task/capability tokens, execution gateway, atomic budgets | Signed engagement policies, multi-tenant controls, secret broker |
| Coordinator | Versioned event-sourced runtime, SQLite log, verified snapshots, crash recovery | Model-driven global planning, mutation, chaining, distributed scheduling |
| Dual graphs | In-memory and SQLite Asset/Exploration stores, optimistic revisions, contradiction audit | Durable distributed graph service |
| Solvers | Concurrent bounded supervisor, leases, timeouts, results, guaranteed retirement | Distributed ephemeral Solver processes in isolated tasks |
| Attack Machine | Typed execution contract | Disposable micro-VM provisioning and evidence export |
| Browser | Direct-CDP client, launcher, isolated context, state/network/DOM/screenshot/replay capture | Custom Chromium build and proxy-enforced egress |
| Micro-VM isolation | Limits, lease/provider contracts, validated lifecycle | Production provisioning, scoped egress, sealing, artifact export |
| Model routing | Single/dual/role policy, telemetry, circuit breaker, runtime fallback | Quality and residency-aware adaptive routing |
| Validation | Separate-identity async validation, deadline, validator-owned evidence, Finding proof gate | Distributed replay, remediation, continuous retest |
| Replay and artifacts | Deterministic state fingerprinting and SHA-256 content-addressed artifacts | Replicated audit and tenant-isolated object storage |
| Evaluation | Resettable lab registry, precision/recall/reproduction/resource metrics | Distributed regression and benchmark service |
| Dataset governance | Provenance, licensing, integrity, split-leakage and secret checks | Reviewed dataset registry and training pipeline |
| XIC research | Configuration, data collection, tokenizer assets, interfaces | Reproducible post-training, evaluation, inference, Coordinator integration |
| Website | React/Flask prototype | Authenticated enterprise product surface |

Public documentation separates the implemented engineering contracts from the intended production
architecture so the direction is clear without presenting roadmap capabilities as completed
code.

## Repository layout

```text
.
├── xlayer-offensive-ai/
│   ├── src/xlayer_offensive_ai/
│   │   ├── attack_machine/    # Disposable execution contracts
│   │   ├── browser/           # AI-native CDP browser contracts
│   │   ├── coordinator/       # Mission decisions and Coordinator Global View
│   │   ├── graphs/            # Asset Graph, Exploration Graph, DualGraphMemory
│   │   ├── microvm/           # Per-task micro-VM lease and lifecycle
│   │   ├── model_routing/     # Single, dual, policy, switching, fallback routing
│   │   ├── solvers/           # Ephemeral Solver contracts and bounded supervisor
│   │   ├── validation/        # Evidence, replay verdict, Finding proof gate
│   │   ├── schemas/           # Versioned event, command, observation envelopes
│   │   ├── storage/           # Event log, snapshots, content-addressed artifacts
│   │   ├── scheduler/         # Information gain, budgets, task leases
│   │   ├── replay/            # Deterministic recovery and fingerprints
│   │   ├── evaluation/        # Resettable labs and metric reports
│   │   ├── datasets/          # Provenance, licensing, integrity, secret checks
│   │   ├── authorization/     # Short-lived signed capability tokens
│   │   ├── execution/         # Fail-closed dispatch gateway
│   │   ├── orchestrator.py    # Current deterministic Coordinator loop
│   │   ├── scope.py           # Fail-closed authorization engine
│   │   └── event_bus.py       # Current event-driven control plane
│   ├── tests/                  # Scope, orchestration, graph, Solver, validation tests
│   ├── docs/                   # Detailed architecture and post-training plan
│   └── examples/               # Local-only scope and demo server
├── xlayer AI -LLM/             # XIC model research
└── xlayer-ai-website/           # React/Flask product prototype
```

## Run the current implementation

Requires Python 3.12 or newer.

```bash
git clone https://github.com/xlayerAI/xlayer-ai.git
cd xlayer-ai/xlayer-offensive-ai
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
```

See [XLayer Offensive AI](xlayer-offensive-ai/README.md),
[Architecture](xlayer-offensive-ai/docs/ARCHITECTURE.md), and
[Model Post-Training Plan](xlayer-offensive-ai/docs/MODEL_POST_TRAINING.md).

## Responsible use

XLayer AI is intended only for lawful research, defensive engineering, and explicitly
authorized enterprise security testing. Do not use this project against systems, accounts,
networks, or data without clear written permission. Users are responsible for applicable laws,
contracts, program rules, platform policies, disclosure requirements, and data licenses.

## Founder

XLayer AI was founded in New York City by **Sandesh Poudel**.

Website: [xlayerai.com](https://xlayerai.com)

## License

No open-source license is included. Copyright applies by default; reuse, redistribution, or
deployment rights are not granted automatically.
