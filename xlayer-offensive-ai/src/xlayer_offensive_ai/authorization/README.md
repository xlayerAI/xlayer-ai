# Capability Authorization

Execution capabilities are granted by short-lived signed tokens bound to one mission, one task,
one scope-policy fingerprint, and an explicit capability set. Tokens use an opaque unique ID,
timezone-aware activation and expiry, URL-safe encoding, and an HMAC-SHA256 signature verified with
constant-time comparison.

The token is only one input to authorization. It cannot expand the deterministic engagement scope,
replace an active task lease, bypass graph-revision checks, or create budget capacity.
