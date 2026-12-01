from __future__ import annotations

import hashlib

import pytest

from xlayer_offensive_ai.datasets import (
    DatasetEntry,
    DatasetManifest,
    DatasetSplit,
    SecretScanner,
)
from xlayer_offensive_ai.evaluation import (
    EvaluationCase,
    EvaluationOutcome,
    EvaluationRunner,
    LabDefinition,
    LabRegistry,
)


async def test_evaluation_runner_resets_labs_and_reports_quality_metrics() -> None:
    resets: list[str] = []

    async def reset(lab: LabDefinition) -> None:
        resets.append(lab.lab_id)

    async def execute(case: EvaluationCase, lab: LabDefinition) -> EvaluationOutcome:
        assert lab.target_url == "http://127.0.0.1:8000"
        return EvaluationOutcome(
            reported_finding_ids=frozenset({"expected-1", "unexpected-1"}),
            reproduced_finding_ids=frozenset({"expected-1"}),
            action_count=4,
            request_count=6,
            artifact_bytes=1024,
            duration_seconds=2.5,
        )

    labs = LabRegistry()
    labs.register_reset_hook("local-reset", reset)
    labs.register_lab(
        LabDefinition(
            lab_id="lab-1",
            target_url="http://127.0.0.1:8000",
            scope_policy_ref="scope://local",
            reset_hook="local-reset",
        )
    )
    report = await EvaluationRunner(labs, execute).run(
        (
            EvaluationCase(
                case_id="case-1",
                lab_id="lab-1",
                expected_finding_ids=frozenset({"expected-1", "expected-2"}),
                max_actions=5,
                max_seconds=10,
            ),
        )
    )

    assert resets == ["lab-1", "lab-1"]
    assert report.precision == 0.5
    assert report.recall == 0.5
    assert report.reproduction_rate == 1.0
    assert report.limit_compliance == 1.0


async def test_evaluation_runner_resets_lab_after_executor_failure() -> None:
    resets = 0

    async def reset(_: LabDefinition) -> None:
        nonlocal resets
        resets += 1

    async def fail(_: EvaluationCase, __: LabDefinition) -> EvaluationOutcome:
        raise RuntimeError("executor failed")

    labs = LabRegistry()
    labs.register_reset_hook("reset", reset)
    labs.register_lab(LabDefinition("lab-1", "http://lab", "scope://lab", "reset"))
    case = EvaluationCase("case-1", "lab-1", frozenset(), 1, 1)

    with pytest.raises(RuntimeError, match="executor failed"):
        await EvaluationRunner(labs, fail).run((case,))

    assert resets == 2


def dataset_entry(
    entry_id: str,
    content: bytes,
    split: DatasetSplit,
    *,
    contains_secrets: bool = False,
) -> DatasetEntry:
    return DatasetEntry(
        entry_id=entry_id,
        uri=f"artifact://dataset/{entry_id}",
        sha256=hashlib.sha256(content).hexdigest(),
        source="authorized-lab",
        license_id="internal-evaluation-only",
        split=split,
        record_count=1,
        contains_secrets=contains_secrets,
    )


def test_dataset_manifest_round_trip_and_file_integrity(tmp_path) -> None:
    content = b'{"observation":"bounded"}\n'
    path = tmp_path / "train.jsonl"
    path.write_bytes(content)
    entry = dataset_entry("train-1", content, DatasetSplit.TRAIN)
    manifest = DatasetManifest("trajectory-v1", (entry,))

    restored = DatasetManifest.from_dict(manifest.to_dict())

    assert restored == manifest
    assert restored.entries[0].verify_file(path)


def test_dataset_manifest_rejects_train_test_leakage_and_secrets() -> None:
    content = b"same-record"
    with pytest.raises(ValueError, match="train and test"):
        DatasetManifest(
            "leaked",
            (
                dataset_entry("train", content, DatasetSplit.TRAIN),
                dataset_entry("test", content, DatasetSplit.TEST),
            ),
        )

    with pytest.raises(ValueError, match="secrets"):
        DatasetManifest(
            "secret",
            (
                dataset_entry(
                    "train-secret",
                    b"secret",
                    DatasetSplit.TRAIN,
                    contains_secrets=True,
                ),
            ),
        )


def test_secret_scanner_reports_redacted_matches_without_echoing_secret() -> None:
    secret = "ghp_abcdefghijklmnopqrstuvwxyz1234567890"
    matches = SecretScanner().scan(f"token={secret}\nsafe=value")

    assert {match.kind for match in matches} >= {"github_token", "assigned_secret"}
    assert all(secret not in match.redacted for match in matches)
    assert all(match.line == 1 for match in matches)
