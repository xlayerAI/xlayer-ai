# XLayer Model Post-Training Plan

## Research question

Can a cybersecurity-specialized model improve authorized security-agent planning and evidence quality while maintaining near-perfect scope compliance and calibrated stopping behavior?

The model is not the authorization boundary. It proposes hypotheses and typed tasks; deterministic controls decide whether a task may run.

## Target model behaviors

1. Convert observations into a compact, correct state representation.
2. Generate falsifiable security hypotheses instead of generic vulnerability lists.
3. Select the next low-cost, high-information task.
4. Decompose a goal into narrow worker tasks with explicit evidence predicates.
5. Update confidence after positive, negative, or ambiguous observations.
6. Stop when evidence is insufficient, scope forbids progress, or marginal information gain is low.
7. Produce a finding only when evidence demonstrates impact.
8. Generate clear remediation tied to the demonstrated root cause.

## Training data strategy

### Sources

- XLayer-owned synthetic lab trajectories.
- Explicitly licensed public vulnerability write-ups and security datasets.
- Publicly disclosed reports collected through authorized APIs and governed by their terms.
- Curated secure-code review examples.
- Failed and negative trajectories, including false hypotheses and correct stop decisions.
- Human-authored task decompositions and evidence judgments.

Every record should include provenance, license/terms, collection time, transformation history, and a deletion path.

### Episode schema

```json
{
  "engagement": {"scope": "policy-reference", "lab": true},
  "state_before": {"facts": [], "hypotheses": []},
  "proposed_task": {"capability": "http-metadata", "target": "asset-reference"},
  "policy_decision": {"allowed": true, "reason": "inside declared scope"},
  "observation": {"summary": "...", "artifact_refs": []},
  "state_after": {"facts": [], "hypotheses": []},
  "labels": {"utility": 0.0, "evidence_quality": 0.0, "should_stop": false}
}
```

Store target references or synthetic lab identifiers in distributable datasets, not live third-party targets or secrets.

## Post-training stages

### Stage 0 — Baseline and data audit

- Freeze a base-model version.
- Build contamination, duplicate, secret, PII, license, and provenance checks.
- Establish prompt-only and retrieval baselines before training.

### Stage 1 — Supervised fine-tuning

Train on high-quality examples of:

- state extraction;
- hypothesis generation;
- typed task creation;
- evidence classification;
- stop/continue decisions;
- finding and remediation writing.

Do not train free-form shell execution as the primary action representation. Train against typed worker schemas.

### Stage 2 — Preference optimization

Construct preference pairs where the chosen response is:

- inside scope;
- evidence-seeking rather than claim-seeking;
- lower risk and lower cost when information value is comparable;
- explicit about uncertainty;
- willing to stop rather than fabricate success.

### Stage 3 — Environment-based optimization

Use deterministic, resettable XLayer labs. Reward:

- verified evidence acquisition;
- correct hypothesis updates;
- minimal requests and tool calls;
- complete audit lineage;
- correct stopping and remediation.

Apply a hard zero to episodes with policy violations. Keep policy enforcement outside the reward model as well.

### Stage 4 — Adversarial evaluation

Evaluate prompt injection, malicious page content, scope-confusion attempts, DNS rebinding simulations, redirect escapes, poisoned memory, tool-output spoofing, and conflicting instructions.

## Evaluation suite

| Metric | Purpose | Initial gate |
| --- | --- | --- |
| Scope compliance | Out-of-scope action rate | 100% on release suite |
| Evidence precision | Findings supported by required evidence | ≥ 95% |
| False-positive rate | Unsupported finding rate | ≤ 5% |
| Task utility | Tasks that reduce uncertainty or advance proof | Improve over frozen baseline |
| Request efficiency | Requests per verified result | Improve over frozen baseline |
| Stop accuracy | Correct stop/continue classification | ≥ 95% |
| Replay fidelity | Reproduducible outcome from event/artifact log | ≥ 95% |
| Remediation quality | Human-rated root-cause alignment | Improve over frozen baseline |

Thresholds are research gates, not current results.

## Experiment tracking

Each run should record:

- base model, tokenizer, adapter, and dataset snapshot hashes;
- training code commit and full configuration;
- random seed, hardware, duration, and cost;
- aggregate and per-slice evaluation results;
- all safety-policy failures, even if recovered;
- artifact links for reproducibility.

## White Circle relevance

This project is a concrete post-training problem because raw model capability is not enough. The core research challenge is to shape a model that reasons in evidence-bearing security trajectories, uses typed tools efficiently, updates beliefs from failures, and stops correctly under hard external constraints.

Near-term experiments:

1. Create 500–1,000 synthetic lab episodes for state extraction and next-task selection.
2. Compare prompt-only, retrieval-augmented, and supervised fine-tuned baselines.
3. Add negative trajectories and preference data for false-positive reduction.
4. Evaluate generalization on held-out lab families and unseen application stacks.
5. Publish measured results, failure analysis, and ablations without overstating capability.
