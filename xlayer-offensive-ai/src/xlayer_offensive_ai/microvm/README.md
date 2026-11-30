# Per-Task Micro-VM Isolation

The micro-VM package defines the execution lease used by an Attack Machine. The target production
design provisions one disposable, strongly isolated environment per task.

## Lifecycle

`requested -> provisioning -> ready -> busy -> sealed -> destroyed`

Invalid transitions are rejected. Sealing requires an artifact manifest; destruction is terminal.

## Required production controls

- immutable, content-addressed base image;
- ephemeral writable layer;
- CPU, memory, disk, action, and wall-clock limits;
- scope-enforcing egress proxy;
- no host socket, control-plane network, or cloud metadata access;
- short-lived capability and credential references;
- complete stdout, trace, network, and artifact capture;
- artifact sealing before export;
- deterministic teardown after every task.

The code in this directory is a provider-neutral lifecycle contract. It does not claim a
production Firecracker, Kata, cloud sandbox, or other backend is already integrated.
