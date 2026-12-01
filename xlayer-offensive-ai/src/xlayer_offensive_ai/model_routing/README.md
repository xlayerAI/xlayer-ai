# Model Routing

XLayer keeps model choice outside the core orchestration contract. The same system can run with
a single model, a dual-model topology, or independent role assignments.

| Mode | Assignment |
| --- | --- |
| Single | One compatible model serves every cognitive role |
| Dual | A planning/reasoning model coordinates; a second model handles execution-facing tasks |
| Role policy | Planner, reasoner, executor, validator-reviewer, and summarizer may use different models |

## Routing inputs

The router evaluates role support, required capabilities, context window, tool support, enabled
state, runtime availability, preferred routes, and ordered fallbacks. The telemetry registry tracks
success, latency, input/output tokens, and cost per model. Consecutive failures open a timed circuit
breaker so routing moves to a compatible fallback and automatically retries the primary after its
cooldown. Quality scoring and data-residency policy remain production integrations.

## Runtime switching

A failed or degraded route can switch to a compatible fallback. The new model receives typed
mission, graph, task, budget, and evidence context. It does not depend on another model's hidden
conversation state.

Independent replay is deliberately outside model routing: changing a model cannot turn a failed
validation into a Finding.
