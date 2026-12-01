from __future__ import annotations

import pytest

from xlayer_offensive_ai.validation import (
    EvidenceBundle,
    IndependentValidationService,
    ValidationRequest,
    ValidationVerdict,
    VerdictKind,
)


def evidence() -> EvidenceBundle:
    return EvidenceBundle(
        candidate_id="candidate-1",
        target_ref="asset://route-1",
        identity_ref="identity://test-user",
        exact_input_refs=("artifact://input-1",),
        before_state_ref="artifact://before",
        after_state_ref="artifact://after",
        impact_statement="an authorization boundary was crossed",
        root_cause="ownership was not verified",
        remediation="verify tenant and ownership on every operation",
        replay_trace_ref="artifact://producer-trace",
    )


def request() -> ValidationRequest:
    return ValidationRequest(
        evidence=evidence(),
        producer_execution_identity="microvm://producer",
        validator_execution_identity="microvm://validator",
        timeout_seconds=2,
        validation_run_id="validator-run-1",
    )


async def test_independent_validation_compiles_only_new_reproduced_evidence() -> None:
    async def reproduce(item: ValidationRequest) -> ValidationVerdict:
        return ValidationVerdict(
            candidate_id=item.evidence.candidate_id,
            kind=VerdictKind.REPRODUCED,
            validator_run_id=item.validation_run_id,
            reproduced_evidence_refs=("artifact://validator-proof",),
            reason="impact independently reproduced",
        )

    record = await IndependentValidationService().validate(
        request(),
        reproduce,
        finding_id="finding-1",
    )

    assert record.verdict.kind is VerdictKind.REPRODUCED
    assert record.finding is not None
    assert "artifact://validator-proof" in record.finding.evidence_refs
    assert not record.timed_out


async def test_rejected_validation_never_creates_finding() -> None:
    async def reject(item: ValidationRequest) -> ValidationVerdict:
        return ValidationVerdict(
            candidate_id=item.evidence.candidate_id,
            kind=VerdictKind.REJECTED,
            validator_run_id=item.validation_run_id,
            reproduced_evidence_refs=(),
            reason="boundary held during independent replay",
        )

    record = await IndependentValidationService().validate(
        request(),
        reject,
        finding_id="finding-1",
    )

    assert record.verdict.kind is VerdictKind.REJECTED
    assert record.finding is None


async def test_validation_timeout_becomes_incomplete_verdict() -> None:
    async def timeout(_: ValidationRequest) -> ValidationVerdict:
        raise TimeoutError

    record = await IndependentValidationService().validate(
        request(),
        timeout,
        finding_id="finding-1",
    )

    assert record.verdict.kind is VerdictKind.INCOMPLETE
    assert record.finding is None
    assert record.timed_out


async def test_reproduction_requires_validator_owned_evidence() -> None:
    async def reuse_source(item: ValidationRequest) -> ValidationVerdict:
        return ValidationVerdict(
            candidate_id=item.evidence.candidate_id,
            kind=VerdictKind.REPRODUCED,
            validator_run_id=item.validation_run_id,
            reproduced_evidence_refs=("artifact://input-1",),
            reason="claimed reproduction",
        )

    record = await IndependentValidationService().validate(
        request(),
        reuse_source,
        finding_id="finding-1",
    )

    assert record.verdict.kind is VerdictKind.INCOMPLETE
    assert record.error_type == "ValueError"
    assert record.finding is None


def test_validation_requires_separate_execution_identity() -> None:
    with pytest.raises(ValueError, match="different execution identity"):
        ValidationRequest(
            evidence=evidence(),
            producer_execution_identity="microvm://same",
            validator_execution_identity="microvm://same",
            timeout_seconds=2,
        )
