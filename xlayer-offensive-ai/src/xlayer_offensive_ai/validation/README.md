# Independent Validation and Finding Gate

XLayer does not report a vulnerability because a model, signature, banner, or single execution
claims one exists.

**NO EXPLOIT = NO REPORT.**

## Evidence bundle

A candidate must carry the affected target and identity, exact input references, before-and-after
state, demonstrated impact, root cause, remediation, and deterministic replay trace.

## Independent replay

Validation is a separate run using recorded preconditions and evidence predicates. Its verdict is
one of:

- `reproduced` — the claimed impact was independently observed;
- `rejected` — replay contradicts the claim;
- `incomplete` — required state or evidence is missing.

## Proof gate

Only a reproduced verdict with validator-owned evidence can compile into a Finding. Rejected or
incomplete candidates return to the Coordinator as negative evidence or new investigation work.

The current package implements the evidence, verdict, Finding, and proof-gate contracts. A
production replay service, remediation generator, retest scheduler, and report renderer remain
integration targets.
