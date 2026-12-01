# Ephemeral Solvers

Solvers are short-lived, task-specific agents created from the current engagement state. XLayer
does not require a permanent agent for each vulnerability class or a fixed crew that runs on
every target.

## Task envelope

Each Solver receives:

- one narrow objective and parent hypothesis;
- a named capability rather than unrestricted execution;
- the minimum relevant graph and evidence references;
- explicit success and failure evidence predicates;
- action, time, and artifact budgets.

Solvers can reason about a suspected mechanism, prepare a bounded experiment, request execution,
interpret observations, and return a structured state delta. They do not own the global plan,
authorization boundary, or final reporting decision.

## Lifecycle

`requested -> active -> completed | blocked | disproved -> retired`

Retirement is explicit so resources and context cannot leak across tasks. The Coordinator keeps
durable results after the Solver process and its Attack Machine are gone.

## Parallelism

Independent hypotheses may create parallel Solvers. Shared state is coordinated through typed
events and graph revisions, preventing isolated chat transcripts from becoming competing sources
of truth.

The local `SolverSupervisor` runs task executors under a concurrency semaphore, atomically reserves
action/time/artifact budgets, acquires a single-owner renewable lease, enforces deadlines and usage
limits, converts failed or timed-out work into structured blocked results, and always releases the
lease and retires the Solver. A distributed supervisor must preserve these cleanup guarantees.
