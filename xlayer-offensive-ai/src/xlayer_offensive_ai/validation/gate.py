from __future__ import annotations

from .models import EvidenceBundle, Finding, ValidationVerdict, VerdictKind


class ProofGate:
    """Prevents a candidate from becoming a Finding without independent reproduction."""

    def compile_finding(
        self,
        *,
        finding_id: str,
        evidence: EvidenceBundle,
        verdict: ValidationVerdict,
    ) -> Finding:
        if verdict.candidate_id != evidence.candidate_id:
            raise ValueError("verdict and evidence candidate IDs do not match")
        if verdict.kind is not VerdictKind.REPRODUCED:
            raise ValueError("NO EXPLOIT = NO REPORT: candidate was not independently reproduced")
        if not verdict.reproduced_evidence_refs:
            raise ValueError("reproduced verdict requires validator evidence")
        required_text = {
            "impact": evidence.impact_statement,
            "root cause": evidence.root_cause,
            "remediation": evidence.remediation,
        }
        missing = [name for name, value in required_text.items() if not value.strip()]
        if missing:
            raise ValueError(f"evidence bundle is missing: {', '.join(missing)}")
        evidence_refs = tuple(
            dict.fromkeys(evidence.exact_input_refs + verdict.reproduced_evidence_refs)
        )
        return Finding(
            finding_id=finding_id,
            candidate_id=evidence.candidate_id,
            target_ref=evidence.target_ref,
            impact=evidence.impact_statement,
            root_cause=evidence.root_cause,
            remediation=evidence.remediation,
            evidence_refs=evidence_refs,
            replay_trace_ref=evidence.replay_trace_ref,
        )
