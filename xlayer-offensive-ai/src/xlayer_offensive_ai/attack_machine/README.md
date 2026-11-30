# Attack Machine

The Attack Machine is XLayer's isolated execution boundary. Solvers reason about bounded
experiments; Attack Machines execute them under deterministic policy and resource controls.

## Request contract

An execution request contains a Solver task ID, authorization decision ID, micro-VM lease ID,
capability name, versioned experiment reference, and typed parameters. Missing authorization is
rejected before execution.

## Result contract

An execution result records status, exit state, observation and artifact references, a structured
state-delta reference, and whether cleanup was verified. Raw artifacts are sealed before the
Coordinator consumes them.

## Separation of responsibilities

- The Coordinator chooses the next investigation goal.
- A Solver designs a narrow experiment.
- The authorization plane grants or denies the capability.
- The micro-VM backend creates disposable isolation.
- The Attack Machine executes and captures evidence.
- The Validator independently replays candidate impact.

The current package defines provider-neutral data contracts. A production scheduler, execution
backend, just-in-time tool builder, egress proxy, and artifact service remain integration work.
