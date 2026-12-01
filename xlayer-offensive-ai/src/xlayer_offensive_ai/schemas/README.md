# Versioned Schemas

The schema package defines the public data boundary between the Coordinator, Solvers, workers,
storage, replay, and future transport adapters.

Version 1 includes immutable event, command, and observation envelopes. Every envelope carries a
schema version and stable identifier. Commands carry an idempotency key and capability name;
observations carry evidence references and a typed state-delta object; events carry correlation,
causation, and optional idempotency metadata.

Unknown schema versions fail closed before data reaches the runtime. New versions must use a new
package and explicit migration rather than silently changing an existing wire format.
