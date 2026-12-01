# Durable Storage

`SQLiteEventStore` is an append-only, per-mission ordered log. It provides atomic writes,
idempotency-key deduplication, conflict detection, WAL durability, and deterministic reads.

`SQLiteSnapshotStore` persists the latest Coordinator projection with a SHA-256 state hash. A
snapshot is accepted only when its metadata and state sequence agree and its content hash verifies.

`ContentAddressedArtifactStore` stores immutable bytes and canonical JSON under their SHA-256
digest. Reads verify the digest before returning content. Production object-storage adapters can
implement the same content-addressed contract.
