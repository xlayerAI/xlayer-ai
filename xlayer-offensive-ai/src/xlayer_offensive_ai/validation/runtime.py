from __future__ import annotations

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from uuid import uuid4

from .gate import ProofGate
from .models import EvidenceBundle, Finding, ValidationVerdict, VerdictKind


@dataclass(frozen=True, slots=True)
class ValidationRequest:
    evidence: EvidenceBundle
    producer_execution_identity: str
    validator_execution_identity: str
    timeout_seconds: int
    validation_run_id: str = field(default_factory=lambda: str(uuid4()))

    def __post_init__(self) -> None:
        if not all(
            value.strip()
            for value in (
                self.producer_execution_identity,
                self.validator_execution_identity,
                self.validation_run_id,
            )
        ):
            raise ValueError("validation execution identities and run ID are required")
        if self.producer_execution_identity == self.validator_execution_identity:
            raise ValueError("validator must use a different execution identity")
        if self.timeout_seconds < 1:
            raise ValueError("validation timeout must be positive")


@dataclass(frozen=True, slots=True)
class ValidationRunRecord:
    request: ValidationRequest
    verdict: ValidationVerdict
    finding: Finding | None
    timed_out: bool
    error_type: str | None = None


ValidationExecutor = Callable[[ValidationRequest], Awaitable[ValidationVerdict]]


class IndependentValidationService:
    """Runs a candidate under a separate identity and applies the Finding proof gate."""

    def __init__(self, proof_gate: ProofGate | None = None) -> None:
        self.proof_gate = proof_gate or ProofGate()

    async def validate(
        self,
        request: ValidationRequest,
        executor: ValidationExecutor,
        *,
        finding_id: str,
    ) -> ValidationRunRecord:
        try:
            async with asyncio.timeout(request.timeout_seconds):
                verdict = await executor(request)
            self._validate_verdict(request, verdict)
            finding = None
            if verdict.kind is VerdictKind.REPRODUCED:
                finding = self.proof_gate.compile_finding(
                    finding_id=finding_id,
                    evidence=request.evidence,
                    verdict=verdict,
                )
            return ValidationRunRecord(request, verdict, finding, timed_out=False)
        except TimeoutError:
            verdict = self._incomplete(request, "independent validation timed out")
            return ValidationRunRecord(
                request,
                verdict,
                None,
                timed_out=True,
                error_type="TimeoutError",
            )
        except Exception as exc:
            verdict = self._incomplete(
                request,
                f"independent validation failed: {type(exc).__name__}",
            )
            return ValidationRunRecord(
                request,
                verdict,
                None,
                timed_out=False,
                error_type=type(exc).__name__,
            )

    @staticmethod
    def _validate_verdict(
        request: ValidationRequest,
        verdict: ValidationVerdict,
    ) -> None:
        if verdict.candidate_id != request.evidence.candidate_id:
            raise ValueError("validator returned a verdict for a different candidate")
        if verdict.validator_run_id != request.validation_run_id:
            raise ValueError("validator run ID does not match the validation request")
        if verdict.kind is VerdictKind.REPRODUCED:
            source_refs = {
                *request.evidence.exact_input_refs,
                request.evidence.before_state_ref,
                request.evidence.after_state_ref,
                request.evidence.replay_trace_ref,
            }
            if not set(verdict.reproduced_evidence_refs) - source_refs:
                raise ValueError("reproduced verdict requires new validator-owned evidence")

    @staticmethod
    def _incomplete(request: ValidationRequest, reason: str) -> ValidationVerdict:
        return ValidationVerdict(
            candidate_id=request.evidence.candidate_id,
            kind=VerdictKind.INCOMPLETE,
            validator_run_id=request.validation_run_id,
            reproduced_evidence_refs=(),
            reason=reason,
        )
