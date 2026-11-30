import json
from pathlib import Path

import pytest

from benchmarks.precision import runner
from benchmarks.precision.manifest import load_manifest
from benchmarks.precision.scoring import metrics, score, summarize
from dr_source.core.utils import TimeoutException
from dr_source.plugins.python.plugin import PythonAstAnalyzer


def make_case(root, case_id="example", source="operate()\n"):
    target = root / "fixtures" / "python" / case_id
    target.mkdir(parents=True)
    (target / "app.py").write_text(source, encoding="utf-8")
    return {
        "id": case_id, "language": "python",
        "target": target.relative_to(root).as_posix(),
        "category": "COMMAND_INJECTION", "cwe": "CWE-78",
        "vulnerable": False, "location": {"file": "app.py", "line": 1},
        "rationale": "No command is evaluated.", "assumptions": "The operation is inert.",
        "characteristics": ["test"], "unsupported_scenario": None,
    }


def finding(**changes):
    return {
        "file": "app.py", "line": 1, "category": "COMMAND_INJECTION",
        "type": "COMMAND_INJECTION (AST Taint)", "message": "evidence",
        "trace": [], "severity": "HIGH", "plugin": "sample analyzer", **changes,
    }


def write_manifest(root, *cases):
    path = root / "manifest.json"
    path.write_text(json.dumps({"schema_version": 1, "cases": cases}), encoding="utf-8")
    return path


def test_manifest_sorts_independent_projects(tmp_path):
    a = make_case(tmp_path, "a")
    b = make_case(tmp_path, "b")
    assert load_manifest(write_manifest(tmp_path, b, a)) == [a, b]


@pytest.mark.parametrize(("changes", "message"), [
    ({"target": "../elsewhere"}, "invalid relative path"),
    ({"category": "SQL_INJECTION"}, "unknown category/CWE mapping"),
    ({"vulnerable": 1}, "vulnerable must be a boolean"),
    ({"location": {"file": "app.py", "line": 2}}, "nonblank line"),
    ({"location": {"file": "other.py", "line": 1}}, "project Python file"),
    ({"assumptions": ""}, "rationale and assumptions are required"),
])
def test_manifest_rejects_invalid_cases(tmp_path, changes, message):
    case = make_case(tmp_path)
    with pytest.raises(ValueError, match=message):
        load_manifest(write_manifest(tmp_path, {**case, **changes}))


def test_manifest_rejects_duplicate_ids_and_overlapping_projects(tmp_path):
    case = make_case(tmp_path)
    with pytest.raises(ValueError, match="duplicate case ID example"):
        load_manifest(write_manifest(tmp_path, case, case))
    with pytest.raises(ValueError, match="fixture projects must be disjoint"):
        load_manifest(write_manifest(tmp_path, case, {**case, "id": "other"}))


def test_manifest_rejects_dependency_inputs(tmp_path):
    case = make_case(tmp_path)
    (tmp_path / case["target"] / "requirements.txt").touch()
    with pytest.raises(ValueError, match="only Python files: requirements.txt"):
        load_manifest(write_manifest(tmp_path, case))


@pytest.mark.parametrize(("vulnerable", "findings", "outcome"), [
    (True, [finding()], "TP"),
    (False, [finding()], "FP"),
    (False, [], "TN"),
    (True, [], "FN"),
])
def test_binary_decisions(tmp_path, vulnerable, findings, outcome):
    case = {**make_case(tmp_path), "vulnerable": vulnerable}
    result = score(case, findings)
    assert result["outcome"] == outcome
    assert result["matched"] == findings
    assert result["unexpected"] == result["duplicates"] == result["failures"] == []


def test_unmatched_findings_cannot_satisfy_a_positive_label(tmp_path):
    case = {**make_case(tmp_path), "vulnerable": True}
    wrong_category = finding(category="SQL_INJECTION", type="SQL_INJECTION")
    wrong_line = finding(line=2)
    wrong_file = finding(file="other.py")
    result = score(case, [wrong_file, wrong_line, wrong_category])
    assert result["outcome"] == "FN"
    assert result["unexpected"] == [wrong_category, wrong_line, wrong_file]
    assert result["matched"] == []


def test_duplicates_are_deterministic_and_do_not_inflate_metrics(tmp_path):
    case = {**make_case(tmp_path), "vulnerable": True}
    first, second = finding(message="first"), finding(message="second")
    result = score(case, [second, first, first])
    assert result == score(case, [first, first, second])
    assert result["matched"] == [first]
    assert result["duplicates"] == [first, second]
    report = summarize([result])
    assert report["global"]["TP"] == report["by_category"]["COMMAND_INJECTION"]["TP"] == 1


def test_zero_denominators_and_failed_cases(tmp_path):
    case = make_case(tmp_path)
    failure = {"kind": "engine_error", "message": "plugin failed"}
    incomplete = score(case, [finding()], [failure])
    assert incomplete["status"] == "incomplete"
    assert incomplete["outcome"] is None
    assert incomplete["failures"] == [failure]
    assert incomplete["matched"] == [finding()]
    assert metrics([incomplete]) == {
        "cases": 1, "scored": 0, "incomplete": 1, "TP": 0, "FP": 0, "TN": 0, "FN": 0,
        "precision": None, "recall": None, "fpr": None, "f1": None,
    }
    assert metrics([score(case, [])])["fpr"] == 0


def test_real_scan_syntax_error_cannot_score_as_tn(tmp_path):
    case = make_case(tmp_path, source="def :\n")
    result = runner.scan_case(case, tmp_path, tmp_path / "db")
    assert result["outcome"] is None
    assert result["status"] == "incomplete"
    assert any(failure["kind"] == "python_input_error" for failure in result["failures"])
    assert str(tmp_path) not in json.dumps(result)


@pytest.mark.parametrize(("error", "kind"), [(RuntimeError, "engine_error"), (TimeoutException, "timeout")])
def test_scanner_logs_analyzer_failure_and_timeout(tmp_path, monkeypatch, error, kind):
    case = make_case(tmp_path)

    def fail(self, file_path):
        raise error("analysis failed")

    monkeypatch.setattr(PythonAstAnalyzer, "analyze", fail)
    result = runner.scan_case(case, tmp_path, tmp_path / "db")
    assert result["status"] == "incomplete"
    assert result["outcome"] is None
    assert [failure["kind"] for failure in result["failures"]] == [kind]


def test_resolution_warning_does_not_invalidate_scoring(tmp_path):
    case = next(case for case in load_manifest(runner.MANIFEST) if case["id"] == "cmd-import-alias")
    result = runner.scan_case(case, runner.HERE, tmp_path / "db")
    # The benchmark does not require the engine to retain its current accuracy.
    assert result["status"] == "completed"
    assert result["outcome"] in {"TP", "FN"}
    assert result["failures"] == []


def test_scans_use_distinct_indexes_and_do_not_load_overlays(tmp_path, monkeypatch):
    first = make_case(tmp_path, "first", "def project_only():\n    return 1\n")
    second = make_case(tmp_path, "second")
    monkeypatch.chdir(tmp_path)
    (tmp_path / ".dr_source_rules.yaml").write_text("[invalid YAML", encoding="utf-8")
    monkeypatch.setattr("platformdirs.user_config_dir", lambda name: str(tmp_path))
    (tmp_path / "knowledge_base.yaml").write_text("[invalid YAML", encoding="utf-8")
    indexes = []
    prepare = PythonAstAnalyzer.prepare

    def record_index(self, context):
        indexes.append(context.project_index)
        prepare(self, context)

    monkeypatch.setattr(PythonAstAnalyzer, "prepare", record_index)
    for case in first, second:
        result = runner.scan_case(case, tmp_path, tmp_path / "db" / case["id"])
        assert result["status"] == "completed"
        assert result["failures"] == []
        assert len(list((tmp_path / "db" / case["id"]).glob("*.db"))) == 1
    assert indexes[0] is not indexes[1]
    located = indexes[0].find_candidates("project_only", language="python")
    assert [Path(candidate.file_path).name for candidate in located] == ["app.py"]
    assert indexes[1].find_candidates("project_only", language="python") == []
