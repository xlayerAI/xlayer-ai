# XLayer Offensive AI

> Event-driven, scope-bound infrastructure for authorized autonomous security validation.

**Status:** Active research scaffold. The control plane, policy engine, event bus, coordinator, one non-destructive worker, CLI, and tests are implemented. Model-driven planning and exploit validation are not yet implemented.

## Why this project exists

Traditional security automation is usually a fixed sequence of scanners. XLayer Offensive AI is exploring a different system: a central reasoning coordinator receives observations, forms testable hypotheses, creates small tasks, dispatches ephemeral workers, and updates shared state from empirical evidence.

The intended loop is:

```mermaid
flowchart TD
    A[Authorized target + scope policy] --> B[Scope gate]
    B --> C[Coordinator]
    C --> D[Task decomposition]
    D --> E[Ephemeral workers]
    E --> F[Observations + evidence]
    F --> G[Shared state / attack graph]
    G --> C
    B -->|deny| H[Audit event]
```

The repository begins with deterministic controls. Future language-model components must operate behind these controls; a model decision can never expand authorization.

## Implemented now

- JSON scope policies with allowed hosts, ports, schemes, private-network policy, and request budgets.
- Fail-closed target validation before execution.
- Private, loopback, link-local, multicast, reserved, and unspecified IP rejection unless explicitly enabled.
- Asynchronous publish/subscribe event bus.
- Central coordinator that emits structured lifecycle and observation events.
- Ephemeral worker interface.
- Non-destructive HTTP metadata worker using a single `HEAD` request and no redirect following.
- CLI commands for dry planning and execution.
- Unit tests and GitHub Actions CI.

## Not implemented yet

- LLM planner or post-trained policy model.
- Browser/CDP worker, authenticated-session handling, or application-state graph.
- Vulnerability exploit workers, payload mutation, exploit chaining, or proof generation.
- NATS JetStream, graph database, distributed scheduling, or isolated micro-VM execution.
- Production authentication, tenancy, secrets management, or observability.

## Quick start

Requires Python 3.12 or newer.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -e '.[dev]'
pytest
```

Windows PowerShell:

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -e ".[dev]"
pytest
```

### Dry-run a plan

The included example is deliberately limited to a local demo server:

```bash
xlayer-offensive plan \
  --scope examples/local-lab.scope.json \
  --target http://127.0.0.1:8000
```

`plan` performs validation only and makes no network request.

### Run the local demo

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

The command emits JSON events for task creation, scope authorization, worker execution, the observation, and completion.

## Scope policy

Example:

```json
{
  "name": "local-lab-only",
  "allowed_hosts": ["127.0.0.1"],
  "allowed_ports": [8000],
  "allowed_schemes": ["http"],
  "allow_private_networks": true,
  "max_requests": 3
}
```

Rules are intentionally explicit:

- An empty host list authorizes nothing.
- Hostnames support exact matches and explicit `*.example.com` wildcards.
- URL credentials and fragments are rejected.
- Ports and schemes must be listed.
- IP safety checks run before a worker is dispatched.
- Redirects are not followed by the current worker.
- The request budget is enforced by the coordinator.

## CLI

```text
xlayer-offensive plan --scope POLICY.json --target URL
xlayer-offensive run  --scope POLICY.json --target URL
```

Exit codes:

- `0`: completed or plan authorized
- `2`: invalid input or scope denied
- `3`: worker/runtime failure

## Engineering direction

The production design separates the system into four planes:

1. **Authorization plane** — immutable engagement scope, policy evaluation, budgets, credentials, and approvals.
2. **Reasoning plane** — coordinator, post-trained planner, hypothesis ranking, and task decomposition.
3. **Execution plane** — sandboxed ephemeral workers with capability-specific interfaces.
4. **Evidence plane** — append-only event stream, artifacts, graph memory, replay, and reporting.

Read [ARCHITECTURE.md](docs/ARCHITECTURE.md) for the target design and [MODEL_POST_TRAINING.md](docs/MODEL_POST_TRAINING.md) for the data and evaluation plan.

## Responsible use

This project is for systems you own or have explicit written permission to test. The current code is deliberately non-destructive. Future capabilities must preserve scope checks, isolation, request budgets, complete audit logs, evidence-based reporting, and safe failure behavior.

## Founder

XLayer AI was founded by **Sandesh Poudel**.
