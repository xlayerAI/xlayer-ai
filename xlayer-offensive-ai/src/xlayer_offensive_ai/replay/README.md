# Deterministic Replay

The replay engine rebuilds a mission projection from its ordered event log. It can start from zero
or from a verified snapshot and produces a canonical SHA-256 fingerprint of the final state.

Full replay and snapshot-plus-tail replay must produce the same state and fingerprint. This is the
foundation for crash recovery, regression evaluation, audit review, and independent validation.
