import json
import shutil
import subprocess
import sys
from copy import deepcopy
from pathlib import Path

import pytest

from benchmarks.precision import gate
from benchmarks.precision.scoring import score, summarize

ROOT = Path(__file__).resolve().parents[1]
REFERENCE = ROOT / "benchmarks/precision/baselines/mission-05.2-working-tree.json"


@pytest.fixture
def reference():
    return json.loads(REFERENCE.read_text(encoding="utf-8"))


def case(report, case_id):
    return next(row for row in report["cases"] if row["id"] == case_id)


def evidence(row, **changes):
    category = row["category"]
    return {
        **row["location"], "category": category, "type": f"{category} (AST Taint)",
        "plugin": "Python AST Analyzer", "severity": "HIGH", "message": "fixture evidence",
        "trace": ["source", "sink"], **changes,
    }


def rescore(report, row, findings, failures=()):
    row.update(score(row, findings, failures, row["resolution_warnings"]))
    report["metrics"] = summarize(report["cases"])
    report["valid"] = all(c["status"] == "completed" for c in report["cases"])


def set_detection(report, case_id, detected):
    row = case(report, case_id)
    rescore(report, row, [evidence(row)] if detected else [])


def test_identical_reference_passes_and_reports_debt(reference):
    result = gate.compare_reports(reference, deepcopy(reference))
    assert result["status"] == "pass"
    assert len(result["case_transitions"]) == 24
    assert result["blocking_regressions"] == result["improvements"] == result["finding_evidence_changes"] == []
    assert result["remaining_debt"] == {
        "FP": ["cmd-quote", "sql-receiver-recorder"],
        "FN": ["cmd-branch-else-constant", "cmd-import-alias", "cmd-local-argument", "sql-return-source"],
    }
    assert result["metrics"]["reference"] == result["metrics"]["candidate"] == reference["metrics"]


@pytest.mark.parametrize(("case_id", "detected", "transition", "status", "kind"), [
    ("cmd-shell-string", False, "TP->FN", "fail", "detection_regression"),
    ("cmd-argument-vector", True, "TN->FP", "fail", "precision_regression"),
    ("cmd-local-argument", True, "FN->TP", "pass", "detection_improvement"),
    ("cmd-quote", False, "FP->TN", "pass", "precision_improvement"),
])
def test_case_transitions(reference, case_id, detected, transition, status, kind):
    candidate = deepcopy(reference)
    set_detection(candidate, case_id, detected)
    result = gate.compare_reports(reference, candidate)
    assert result["status"] == status
    row = next(row for row in result["case_transitions"] if row["id"] == case_id)
    assert row["transition"] == transition
    assert row["kind"] == kind
    records = result["blocking_regressions" if status == "fail" else "improvements"]
    assert records == [row]


@pytest.mark.parametrize(("lost", "detected", "improved"), [
    ("cmd-shell-string", False, "cmd-local-argument"),
    ("cmd-argument-vector", True, "cmd-quote"),
])
def test_aggregate_neutral_changes_still_fail(reference, lost, detected, improved):
    candidate = deepcopy(reference)
    set_detection(candidate, lost, detected)
    set_detection(candidate, improved, not detected)
    assert candidate["metrics"] == reference["metrics"]
    result = gate.compare_reports(reference, candidate)
    assert result["status"] == "fail"
    assert [r["id"] for r in result["blocking_regressions"]] == [lost]
    assert [r["id"] for r in result["improvements"]] == [improved]


def test_partial_report_cannot_gate(reference):
    candidate = deepcopy(reference)
    candidate["cases"] = candidate["cases"][:1]
    candidate["metrics"] = summarize(candidate["cases"])
    with pytest.raises(ValueError, match="missing cases"):
        gate.compare_reports(reference, candidate)


def test_equal_report_digests_do_not_bypass_current_fixture_validation(reference, tmp_path):
    shutil.copytree(gate.MANIFEST.parent / "fixtures", tmp_path / "fixtures")
    manifest = tmp_path / "manifest.json"
    shutil.copyfile(gate.MANIFEST, manifest)
    fixture = tmp_path / "fixtures/python/cmd-argument-vector/app.py"
    fixture.write_text(fixture.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="reference report: corpus digest differs"):
        gate.compare_reports(reference, reference, manifest)


@pytest.mark.parametrize(("change", "message"), [
    (lambda r: r["cases"].pop(), "missing cases"),
    (lambda r: r["cases"].append(deepcopy(r["cases"][0])), "duplicate case ID"),
    (lambda r: r["metadata"].update(corpus_sha256="a"*64), "corpus digest"),
    (lambda r: r["cases"][0].update(vulnerable=True), "vulnerable differs from manifest"),
    (lambda r: r["cases"][0]["location"].update(line=42), "location differs from manifest"),
    (lambda r: r["cases"][0].update(category="SQL_INJECTION"), "category differs from manifest"),
    (lambda r: r["metadata"]["analyzers"].update(python_ast="other:Plugin"), "analyzers"),
    (lambda r: r["metadata"]["dependencies"].update(pyyaml="99"), "dependencies"),
    (lambda r: r["metadata"].update(python="3.12.0"), "python"),
    (lambda r: r["metadata"].update(python_hash_seed="1"), "python_hash_seed"),
    (lambda r: r["metadata"].update(ruleset="overlay"), "factory"),
    (lambda r: r["metrics"]["global"].update(FN=0), "metrics differ"),
    (lambda r: r["cases"][0].update(outcome="FP"), "outcome inconsistent"),
    (lambda r: r["cases"][0].update(status="partial"), "status inconsistent"),
    (lambda r: r.update(valid=False), "valid flag inconsistent"),
    (lambda r: r.update(schema_version=2), "schema version"),
    (lambda r: r["metadata"].pop("python"), "metadata missing"),
    (lambda r: r["cases"][0]["unexpected"].append({"line": 1}), "finding"),
    (lambda r: r["cases"][0]["unexpected"].append(evidence(r["cases"][0])), "partition"),
    (lambda r: case(r, "cmd-shell-string")["matched"][0].update(line=True), "finding"),
])
def test_invalid_reports_are_rejected(reference, change, message):
    candidate = deepcopy(reference)
    change(candidate)
    with pytest.raises(ValueError, match=message):
        gate.compare_reports(reference, candidate)


@pytest.mark.parametrize("side", ["reference", "candidate"])
def test_incomplete_reports_are_rejected(reference, side):
    incomplete = deepcopy(reference)
    rescore(incomplete, incomplete["cases"][0], [], [{"kind": "timeout", "message": "fixture timed out"}])
    with pytest.raises(ValueError, match=rf"{side}.*incomplete"):
        gate.compare_reports(incomplete, reference) if side == "reference" else gate.compare_reports(reference, incomplete)


@pytest.mark.parametrize("partition", ["duplicates", "unexpected"])
def test_new_observations_block_with_multiplicity(reference, partition):
    case_id = "cmd-shell-string"
    row = case(reference, case_id)
    match = row["matched"][0]
    observation = match if partition == "duplicates" else evidence(row, line=row["location"]["line"] + 1)
    rescore(reference, row, [match, observation])
    candidate = deepcopy(reference)
    rescore(candidate, case(candidate, case_id), [match, observation, observation])
    result = gate.compare_reports(reference, candidate)
    assert result["status"] == "fail"
    assert [(r["id"], r["kind"], r["count"]) for r in result["blocking_regressions"]] == [
        (case_id, f"new_{partition}", 1)
    ]
    reverse = gate.compare_reports(candidate, reference)
    assert reverse["status"] == "pass"
    assert [(r["kind"], r["count"]) for r in reverse["improvements"]] == [(f"removed_{partition}", 1)]


@pytest.mark.parametrize("partition", ["duplicates", "unexpected"])
def test_new_observations_from_zero_block(reference, partition):
    candidate = deepcopy(reference)
    row = case(candidate, "cmd-shell-string")
    match = row["matched"][0]
    observation = match if partition == "duplicates" else evidence(row, file="other.py")
    rescore(candidate, row, [match, observation])
    result = gate.compare_reports(reference, candidate)
    assert result["status"] == "fail"
    assert [(r["kind"], r["count"]) for r in result["blocking_regressions"]] == [(f"new_{partition}", 1)]


def test_matched_evidence_changes_are_reviewable(reference):
    candidate = deepcopy(reference)
    case(candidate, "cmd-shell-string")["matched"][0].update(
        message="changed message", trace=["changed trace"], severity="MEDIUM", plugin="changed analyzer"
    )
    result = gate.compare_reports(reference, candidate)
    assert result["status"] == "pass"
    changes = result["finding_evidence_changes"]
    assert [(r["id"], r["kind"], r["fields"]) for r in changes] == [
        ("cmd-shell-string", "matched_changed", ["message", "plugin", "severity", "trace"])
    ]


def test_ruleset_and_implementation_identity_may_change(reference):
    candidate = deepcopy(reference)
    candidate["metadata"].update(commit="a"*40, version="0.173.0", engine_worktree_modified=False, ruleset_sha256="b"*64)
    result = gate.compare_reports(reference, candidate)
    assert result["status"] == "pass"
    assert result["comparability"]["ruleset_sha256"] == {
        "reference": reference["metadata"]["ruleset_sha256"], "candidate": "b"*64, "changed": True,
    }
    assert result["candidate_identity"]["commit"] == "a"*40
    set_detection(candidate, "cmd-shell-string", False)
    assert gate.compare_reports(reference, candidate)["status"] == "fail"


def test_equivalent_report_order_is_deterministic(reference):
    candidate = deepcopy(reference)
    candidate["cases"].reverse()
    assert gate.compare_reports(reference, candidate) == gate.compare_reports(reference, reference)


@pytest.mark.parametrize(("variant", "code", "status"), [
    ("valid", 0, "pass"), ("regressed", 1, "fail"), ("bad_json", 2, "invalid"),
    ("missing", 2, "invalid"), ("duplicate_key", 2, "invalid"), ("nonfinite", 2, "invalid"),
])
def test_cli_exit_codes(reference, tmp_path, capsys, variant, code, status):
    candidate = tmp_path / "candidate.json"
    if variant == "regressed":
        set_detection(reference, "cmd-shell-string", False)
    if variant in {"valid", "regressed"}:
        candidate.write_text(json.dumps(reference), encoding="utf-8")
    elif variant != "missing":
        candidate.write_text({
            "bad_json": "{", "duplicate_key": '{"schema_version": 1, "schema_version": 1}',
            "nonfinite": '{"schema_version": NaN}',
        }[variant], encoding="utf-8")
    args = ["--reference", str(REFERENCE), "--candidate", str(candidate)]
    assert gate.main(args) == code
    captured = capsys.readouterr()
    assert json.loads(captured.out)["status"] == status
    assert bool(captured.err) == (code == 2)
    assert gate.main(args) == code
    assert capsys.readouterr() == captured


def test_existing_runner_exit_codes_still_allow_partial_scans(tmp_path, capsys):
    command = [sys.executable, "-m", "benchmarks.precision.runner", "--case"]
    partial = subprocess.run(command + ["cmd-argument-vector"], cwd=ROOT, capture_output=True, text=True)
    assert partial.returncode == 0
    assert len(json.loads(partial.stdout)["cases"]) == 1
    candidate = tmp_path / "partial.json"
    candidate.write_text(partial.stdout, encoding="utf-8")
    assert gate.main(["--reference", str(REFERENCE), "--candidate", str(candidate)]) == 2
    assert "missing cases" in capsys.readouterr().err
    invalid = subprocess.run(command + ["unknown-case"], cwd=ROOT, capture_output=True, text=True)
    assert invalid.returncode == 2
    assert "unknown case IDs" in invalid.stderr
