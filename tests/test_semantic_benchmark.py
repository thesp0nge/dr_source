"""Synthetic scoring records and real Scanner characterization controls."""

import copy
import json
import os
import shutil

import pytest

from benchmarks.semantic.manifest import KINDS, load_manifest
from benchmarks.semantic.runner import MANIFEST, adapter_request, observe_case, run, source_module
from benchmarks.semantic.scoring import (REFERENCE_CORPUS, score_legacy, score_semantic,
                                         validate_observations)


@pytest.fixture(scope="module")
def cases():
    return {case["id"]: case for case in load_manifest(MANIFEST)}


def synthetic(case, **overrides):
    """Construct a test-only observation, never a production claim."""
    decision = case["expectation"]["decision"]
    return {
        "id": case["id"], "query": case["query"], "decision": decision,
        "identity": case["truth"]["identity"] if decision == "justified" else None,
        "provider": case["truth"]["providers"][0]
        if decision == "justified" and case["query"]["kind"] == "member" else None,
        "discovered": [],
        "compatible": ([case["truth"]["identity"]] if decision == "justified"
                       else case["expectation"]["candidates"]),
        "legacy_assessment": case["expectation"]["legacy_assessment"],
        "reason": case["expectation"]["reason"], "detail": None,
        "coverage": {"indexing": "incomplete" if case["fault"] else "complete",
                     "import_environment": "established", "limitations": []},
        "execution_errors": [],
        **overrides,
    }


def input_records(*records):
    return {"schema_version": 2, "observations": list(records)}


def harness(cases, errors=None):
    """Synthetic independent harness channel for scorer tests."""
    receipts = {}
    for case in cases:
        fault = case["fault"]
        order = [case["first_index"]] if case["first_index"] else []
        failures = list((errors or {}).get(case["id"], []))
        observed = None
        if fault:
            order = [fault["file"]]
            failures.append({**fault, "reason": "synthetic harness", "injected": True})
            observed = {**fault, "triggered": True, "acknowledged": False,
                        "registration": "absent" if fault["stage"] == "before-registration" else "partial"}
        receipts[case["id"]] = {"errors": failures, "fault": observed, "index_order": order}
    return {"corpus_sha256": REFERENCE_CORPUS, "cases": receipts}


def test_corpus_contract(cases):
    assert len(cases) == 35
    assert {kind: sum(case["query"]["kind"] == kind for case in cases.values())
            for kind in KINDS} == {"provider": 3, "member": 21, "call": 11}
    case = cases["multiple-unique-members"]
    assert case["truth"]["identity"] == {
        "file": "service.py", "line": 3, "column": 0, "kind": "function", "owner": None, "name": "render",
    }
    assert cases["dotted-member"]["truth"]["providers"] == [
        {"file": "pkg/leaf.py", "kind": "module", "module": "pkg.leaf"},
    ]
    assert cases["same-line-calls"]["query"]["span"] == {
        "file": "app.py", "line": 2, "column": 0, "end_line": 2, "end_column": 15,
    }


@pytest.mark.parametrize("mutation, message", [
    ("duplicate", "duplicate case ID"),
    ("schema", "unsupported manifest schema"),
    ("wrong_import", "query does not match its import"),
    ("span", "exactly identify"),
    ("declaration", "nonexistent declaration"),
    ("provider", "provider path"),
    ("contradiction", "contradictory semantic expectation"),
    ("escape", "invalid relative path"),
    ("symlink", "symlink"),
])
def test_manifest_rejects_bad_inputs(tmp_path, cases, mutation, message):
    case = copy.deepcopy(cases["same-name-member"])
    target = tmp_path / case["target"]
    shutil.copytree(MANIFEST.parent / case["target"], target)
    data = {"schema_version": 2, "cases": [case]}
    if mutation == "duplicate":
        data["cases"].append(case)
    elif mutation == "schema":
        data["schema_version"] = 1
    elif mutation == "wrong_import":
        case["query"]["module"] = "peer"
    elif mutation == "span":
        case["query"]["span"]["end_column"] -= 1
    elif mutation == "declaration":
        case["truth"]["identity"]["line"] = 999
    elif mutation == "provider":
        case["truth"]["providers"][0]["file"] = "peer.py"
    elif mutation == "contradiction":
        case["expectation"].update(decision="unbound", reason="missing_member")
    elif mutation == "escape":
        case["target"] = "../other"
    elif mutation == "symlink":
        (target / "alias.py").symlink_to(target / "app.py")
    manifest = tmp_path / "manifest.json"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ValueError, match=message):
        load_manifest(manifest)


def test_valid_claims_and_wrong_member(cases):
    provider, member = (cases[id] for id in ("simple-provider", "same-name-member"))
    subset = [provider, member]
    valid = score_semantic(subset, input_records(synthetic(provider), synthetic(member)), "M03.2")
    assert valid["acceptance"] == "partial"
    assert valid["local_result"] == "pass"
    for kind in ("provider", "member"):
        metrics = valid["domains"][kind]
        assert (metrics["justified_coverage"], metrics["exact_identity_accuracy"],
                metrics["must_justify_satisfied"]) == (1.0, 1.0, 1)
    wrong = synthetic(member, identity={**member["truth"]["identity"], "file": "peer.py"})
    invalid = score_semantic(subset, input_records(synthetic(provider), wrong), "M03.2")
    assert invalid["local_result"] == "fail"
    assert invalid["domains"]["provider"]["correct_justified"] == 1
    metrics = invalid["domains"]["member"]
    assert (metrics["incorrect_justified"], metrics["must_justify_unsatisfied"],
            metrics["exact_identity_accuracy"]) == (1, 1, 0.0)


def test_unavailable_decline_and_deferred(cases):
    provider, call = (cases[id] for id in ("simple-provider", "direct-call"))
    subset = [provider, call]
    unavailable = score_semantic(subset, input_records(), "M03.2")
    assert unavailable["acceptance"] == "partial"
    assert unavailable["local_result"] == "unavailable"
    assert unavailable["domains"]["provider"]["unavailable"] == 1
    assert unavailable["domains"]["provider"]["justified_coverage"] == 0.0
    assert unavailable["domains"]["provider"]["exact_identity_accuracy"] is None
    assert unavailable["domains"]["call"]["must_justify_unsatisfied"] == 0
    assert unavailable["domains"]["call"]["justified_coverage"] is None
    declined = synthetic(provider, decision="unknown", identity=None, compatible=[], reason="other")
    assert score_semantic(subset, input_records(declined), "M03.2")["local_result"] == "fail"
    assert score_semantic(subset, input_records(synthetic(provider)), "M04")["local_result"] == "fail"
    early = score_semantic(subset, input_records(synthetic(provider), synthetic(call)), "M03.2")
    assert early["domains"]["call"]["premature_justified"] == 1
    assert early["local_result"] == "fail"


def test_ambiguity_uses_exact_sets(cases):
    provider, collision = (cases[id] for id in ("simple-provider", "collision-module-first"))
    observations = [synthetic(provider), synthetic(collision)]
    execution = harness([provider, collision])
    ordered = score_semantic([provider, collision], input_records(*observations), "M03.2", execution)
    reversed_set = synthetic(collision, compatible=list(reversed(observations[1]["compatible"])))
    reversed_score = score_semantic([collision, provider], input_records(reversed_set, observations[0]),
                                    "M03.2", execution)
    assert ordered == reversed_score
    assert ordered["local_result"] == "pass"
    assert ordered["domains"]["provider"]["ambiguous_candidate_accuracy"] == 1.0
    wrong = synthetic(collision, compatible=[
        observations[1]["compatible"][0], {"file": "peer.py", "kind": "module", "module": "peer"},
    ])
    wrong_score = score_semantic([provider, collision], input_records(observations[0], wrong), "M03.2", execution)
    assert wrong_score["domains"]["provider"]["ambiguous_candidate_accuracy"] == 0.0
    assert wrong_score["local_result"] == "fail"


def test_legacy_assessment_is_independent_and_exact(cases):
    call = cases["parameter-shadow"]
    correct = synthetic(call)
    wrong = synthetic(call, legacy_assessment="target_contradicted")
    matched = score_semantic([call], input_records(correct), "M04")
    mismatched = score_semantic([call], input_records(wrong), "M04")
    assert correct["decision"] == wrong["decision"] == "unknown"
    assert matched["domains"]["call"]["legacy_assessments_exact"] == 1
    assert mismatched["domains"]["call"]["legacy_assessments_exact"] == 0


def test_execution_failure_prevents_justification(cases):
    case = cases["simple-provider"]
    failure = {"stage": "index", "file": "service.py", "reason": "synthetic failure", "injected": False}
    report = score_semantic([case], input_records(synthetic(case, execution_errors=[failure])), "M03.2")
    assert report["acceptance"] == "invalid_execution"
    assert report["domains"]["provider"]["execution_failures"] == 1
    assert report["domains"]["provider"]["incorrect_justified"] == 1
    omitted = score_semantic([case], input_records(), "M03.2", execution=harness([case], errors={case["id"]: [failure]}))
    assert omitted["domains"]["provider"]["unavailable"] == 1
    assert omitted["domains"]["provider"]["execution_failures"] == 1


def test_report_schema_query_and_duplicates(cases):
    provider, call = (cases[id] for id in ("simple-provider", "direct-call"))
    valid = synthetic(provider)
    for payload, message in [
        ({**input_records(valid), "schema_version": 1}, "unsupported observation schema"),
        (input_records({**valid, "query": call["query"]}), "query kind or span mismatch"),
        (input_records(valid, valid), "duplicate observation"),
        (input_records({**valid, "id": "missing"}), "unknown observation case ID"),
    ]:
        with pytest.raises(ValueError, match=message):
            validate_observations(payload, [provider, call])


@pytest.mark.parametrize("stage, retained, target, status", [
    ("before-registration", None, "peer.py", "resolved"),
    ("after-partial-registration", "service.py", None, "unresolved"),
])
def test_fault_control(cases, tmp_path, stage, retained, target, status):
    case = cases[f"index-{stage}"]
    report = observe_case(case, MANIFEST.parent / case["target"], tmp_path)
    assert report["execution"] == "expected_index_failure"
    assert [(error["file"], error["stage"], error["injected"]) for error in report["execution_errors"]] == [
        ("service.py", stage, True),
    ]
    assert report["harness_evidence"]["fault"] == {
        "file": "service.py", "stage": stage, "triggered": True, "acknowledged": False,
        "registration": "partial" if retained else "absent",
    }
    observed = report["legacy"]
    assert observed["index_facts"]["retained_module_file"] == retained
    assert observed["index_facts"]["expected_files"] == ["app.py", "peer.py", "service.py"]
    assert observed["index_facts"]["acknowledged_files"] == ["app.py", "peer.py"]
    assert observed["index_facts"]["successful_files"] == (
        ["app.py", "peer.py", "service.py"] if retained else ["app.py", "peer.py"])
    assert {(a["status"], (a["selected"] or {}).get("file")) for a in observed["attempts"]} == {(status, target)}


def test_legacy_collision_order_shadowing_and_span():
    report = run(["collision-module-first", "collision-package-first", "shadow-before", "same-line-calls",
                  "local-dispatch", "legacy-external-finding"])
    assert report["execution_valid"] is True
    assert report["semantic"]["acceptance"] == "partial"
    assert report["semantic"]["local_result"] == "pass"
    rows = {row["id"]: row for row in report["cases"]}
    for id, path in [("collision-module-first", "service.py"), ("collision-package-first", "service/__init__.py")]:
        legacy = rows[id]["legacy"]
        assert {a["selected"]["file"] for a in legacy["attempts"]} == {path}
        assert {item["file"] for item in legacy["index_facts"]["declarations"]} == {
            "service.py", "service/__init__.py",
        }
    assert {a["selected"]["file"] for a in rows["shadow-before"]["legacy"]["attempts"]} == {"service.py"}
    row = rows["same-line-calls"]["legacy"]
    assert {(a["span"]["line"], a["span"]["column"]) for a in row["attempts"]} == {(2, 0)}
    assert len({a["context"]["detector"] for a in row["attempts"]}) > 1
    local = rows["local-dispatch"]["legacy"]
    assert local["attempts"] == []
    assert {tuple(a["declaration_position"]) for a in local["bypasses"]} == {(1, 0)}
    finding, = rows["legacy-external-finding"]["findings"]
    assert (finding["category"], finding["file"], finding["line"]) == ("COMMAND_INJECTION", "peer.py", 3)
    assert "Passed to render() in peer.py at line 4" in finding["trace"]


def test_isolated_repeat_does_not_retain_injections_or_bindings(monkeypatch):
    before = os.environ.get("DR_SOURCE_DB_DIRECTORY")
    monkeypatch.setenv("PYTHONHASHSEED", "0")
    ids = ["index-before-registration", "same-name-member", "external-singleton"]
    first = run(ids)
    second = run(list(reversed(ids)))
    assert first == second
    assert first["execution_counts"] == {"completed": 2, "expected_index_failure": 1, "error": 0}
    assert os.environ.get("DR_SOURCE_DB_DIRECTORY") == before
    rows = {row["id"]: row for row in first["cases"]}
    assert {a["selected"]["file"] for a in rows["same-name-member"]["legacy"]["attempts"]} == {"service.py"}
    assert {a["selected"]["file"] for a in rows["external-singleton"]["legacy"]["attempts"]} == {"peer.py"}


def test_known_fault_remains_separate_from_semantic_acceptance(cases):
    positive, fault = (cases[id] for id in ("simple-provider", "index-before-registration"))
    subset = [positive, fault]
    report = score_semantic(subset, input_records(synthetic(positive), synthetic(fault)), "M03.2")
    assert report["local_result"] == "fail"
    error = {**fault["fault"], "reason": "synthetic injected failure", "injected": True}
    failed_index = synthetic(fault, execution_errors=[error], coverage={
        "indexing": "incomplete", "import_environment": "established", "limitations": [
            {"kind": "missing_evidence", "relevant": True, "detail": "registration failed"}],
    })
    report = score_semantic(subset, input_records(synthetic(positive), failed_index), "M03.2", harness(subset))
    assert report["local_result"] == "pass"
    assert report["domains"]["member"]["execution_events"] == 1
    assert report["domains"]["member"]["execution_failures"] == 1
    assert report["domains"]["member"]["unexpected_execution_failures"] == 0


def test_preserves_recursive_invocation_contexts(cases, tmp_path):
    project = tmp_path / "fixture"
    project.mkdir()
    files = {
        "app.py": ("from flask import request\nfrom wrapper import wrap\n"
                   "value = request.args.get('value')\nwrap(value); wrap(value)\n"),
        "wrapper.py": "from service import render\ndef wrap(value):\n    render(value)\n",
        "service.py": "def render(value):\n    return value\n",
    }
    for file, code in files.items():
        (project / file).write_text(code, encoding="utf-8")
    case = {**cases["direct-call"], "legacy_span": {
        "file": "wrapper.py", "line": 3, "column": 4, "end_line": 3, "end_column": 17,
    }}
    report = observe_case(case, project, tmp_path / "run")
    assert report["execution"] == "completed"
    attempts = [item for item in report["legacy"]["attempts"]
                if item["context"]["detector"] == "COMMAND_INJECTION"]
    stacks = [item["context"]["invocations"] for item in attempts]
    assert sorted((stack[0]["line"], stack[0]["column"]) for stack in stacks if stack) == [(4, 0), (4, 13)]
    assert stacks.count([]) == 1
    assert {item["selected"]["file"] for item in attempts} == {"service.py"}


def test_integrity_single_positive_is_partial(cases):
    case = cases["simple-provider"]
    report = score_semantic([case], input_records(synthetic(case)), "M03.2")
    assert (report["measurement_scope"], report["local_result"], report["acceptance"]) == ("partial", "pass", "partial")


def test_integrity_semantic_fault_cannot_verify_experiment(cases):
    positive, fault = (cases[id] for id in ("simple-provider", "index-before-registration"))
    error = {**fault["fault"], "reason": "semantic self-report", "injected": True}
    observed = synthetic(fault, execution_errors=[error], coverage={
        "indexing": "incomplete", "import_environment": "established", "limitations": [],
    })
    report = score_semantic([positive, fault], input_records(synthetic(positive), observed), "M03.2")
    assert not report["cases"][fault["id"]]["expectation_satisfied"]


def test_integrity_proof_blocking_limitation(cases):
    case = cases["simple-provider"]
    observed = synthetic(case, coverage={
        "indexing": "complete", "import_environment": "established",
        "limitations": [{"kind": "missing_evidence", "relevant": True, "detail": "provider evidence missing"}],
    })
    assert score_semantic([case], input_records(observed), "M03.2")["domains"]["provider"]["correct_justified"] == 0


@pytest.mark.parametrize("id", ["external-singleton", "provider-import"])
def test_integrity_decline_reason_is_required(cases, id):
    case = cases[id]
    report = score_semantic([case], input_records(synthetic(case, reason="resource_exhaustion" if id == "external-singleton" else "other",
                                           detail="budget exhausted")), "M03.2")
    assert not report["cases"][id]["expectation_satisfied"]


def test_integrity_unexpected_execution_failure_beats_unavailable(cases):
    case = cases["simple-provider"]
    error = {"stage": "index", "file": "service.py", "reason": "unexpected failure", "injected": False}
    report = score_semantic([case], input_records(), "M03.2", execution=harness([case], errors={case["id"]: [error]}))
    assert report["acceptance"] == "invalid_execution"


@pytest.fixture
def full_inputs(cases):
    population = list(cases.values())
    observations = input_records(*(synthetic(case) for case in population
                                   if case["expectation"]["mission"] == "M03.2"))
    return population, observations, harness(population)


def test_full_synthetic_m032_acceptance(full_inputs):
    population, observations, execution = full_inputs
    result = score_semantic(population, observations, "M03.2", execution)
    assert (result["acceptance"], result["local_result"], result["measurement_scope"]) == ("pass", "pass", "full")
    assert result["missing_case_ids"] == result["missing_execution_case_ids"] == []
    assert result["domains"]["provider"]["must_justify_satisfied"] == 1
    assert result["domains"]["member"]["must_justify_satisfied"] == 5
    assert result["domains"]["provider"]["ambiguous_exact"] == 2
    assert result["domains"]["call"]["deferred"] == 11


@pytest.mark.parametrize("id", ["collision-module-first", "collision-package-first", "index-before-registration",
                                "index-after-partial-registration", "same-name-member", "direct-call"])
def test_omitting_required_population_never_passes_full_acceptance(full_inputs, id):
    population, observations, execution = full_inputs
    population = [case for case in population if case["id"] != id]
    observations["observations"] = [row for row in observations["observations"] if row["id"] != id]
    del execution["cases"][id]
    result = score_semantic(population, observations, "M03.2", execution)
    assert (result["measurement_scope"], result["acceptance"], result["local_result"]) == ("partial", "partial", "pass")
    assert result["missing_case_ids"] == [id]


def test_full_acceptance_requires_active_observations_and_harness_population(full_inputs):
    population, observations, execution = full_inputs
    selected = "simple-provider"
    receipt = execution["cases"].pop(selected)
    result = score_semantic(population, observations, "M03.2", execution)
    assert (result["acceptance"], result["local_result"], result["missing_execution_case_ids"]) == (
        "fail", "pass", [selected])
    execution["cases"][selected] = receipt
    observations["observations"] = [row for row in observations["observations"] if row["id"] != selected]
    result = score_semantic(population, observations, "M03.2", execution)
    assert result["acceptance"] == "fail"
    assert result["domains"]["provider"]["must_justify_unsatisfied"] == 1
    assert result["cases"][selected]["decision"] == "unavailable"


def test_population_and_harness_corpus_are_independently_checked(full_inputs):
    population, observations, execution = full_inputs
    with pytest.raises(ValueError, match="duplicate case"):
        score_semantic([*population, population[0]], observations, "M03.2", execution)
    with pytest.raises(ValueError, match="unexpected or changed case"):
        score_semantic([*population, {**population[0], "id": "unexpected"}], observations, "M03.2", execution)
    changed = copy.deepcopy(population)
    changed[0]["truth"]["runtime"] = "different labels"
    with pytest.raises(ValueError, match="unexpected or changed case"):
        score_semantic(changed, observations, "M03.2", execution)
    with pytest.raises(ValueError, match="harness corpus digest"):
        score_semantic(population, observations, "M03.2", {**execution, "corpus_sha256": "0" * 64})


@pytest.mark.parametrize("key, value", [("file", "peer.py"), ("stage", "after-partial-registration"),
                                         ("triggered", "yes")])
def test_rejects_wrong_fault_identity_or_type(cases, key, value):
    case = cases["index-before-registration"]
    execution = harness([case])
    execution["cases"][case["id"]]["fault"][key] = value
    with pytest.raises(ValueError, match="fault evidence does not match"):
        score_semantic([case], input_records(synthetic(case)), "M03.2", execution)


@pytest.mark.parametrize("key, value", [("acknowledged", True), ("registration", "partial"), ("triggered", False)])
def test_incorrect_fault_state_invalidates_measurement(full_inputs, key, value):
    population, observations, execution = full_inputs
    execution["cases"]["index-before-registration"]["fault"][key] = value
    assert score_semantic(population, observations, "M03.2", execution)["acceptance"] == "invalid_execution"


def test_unknown_execution_ids_and_stages_are_rejected(cases):
    case = cases["simple-provider"]
    execution = harness([case])
    execution["cases"]["unknown"] = execution["cases"][case["id"]]
    with pytest.raises(ValueError, match="unknown execution-evidence case ID"):
        score_semantic([case], input_records(), "M03.2", execution)
    execution["cases"].pop("unknown")
    execution["cases"][case["id"]]["errors"].append(
        {"stage": "wrong-stage", "file": None, "reason": "synthetic", "injected": False})
    with pytest.raises(ValueError, match="invalid execution error"):
        score_semantic([case], input_records(), "M03.2", execution)


@pytest.mark.parametrize("id, mission", [("simple-provider", "M03.2"), ("collision-module-first", "M03.2"),
                                        ("missing-member", "M03.2"), ("local-dispatch", "M04")])
def test_informational_and_blocking_coverage(cases, id, mission):
    case = cases[id]
    coverage = {"indexing": "complete", "import_environment": "not_required" if mission == "M04" else "established",
                "limitations": [{"kind": "informational", "relevant": True, "detail": "bounded model"},
                                {"kind": "missing_evidence", "relevant": False, "detail": "unrelated scope"}]}
    evidence = harness([case])
    valid = score_semantic([case], input_records(synthetic(case, coverage=coverage)), mission, evidence)
    assert valid["cases"][id]["expectation_satisfied"]
    for kind in ("missing_evidence", "unsupported_semantics", "resource_exhaustion", "proof_blocker"):
        blocked = {**coverage, "limitations": [{"kind": kind, "relevant": True, "detail": "test detail"}]}
        result = score_semantic([case], input_records(synthetic(case, coverage=blocked)), mission, evidence)
        assert not result["cases"][id]["expectation_satisfied"]
        if case["expectation"]["decision"] == "justified":
            assert result["domains"][case["query"]["kind"]]["wrong_identity"] == 0
            assert result["domains"][case["query"]["kind"]]["outside_proof_boundary"] == 1


def test_discovery_and_compatible_alternatives_are_independent(cases):
    case = cases["external-singleton"]
    unrelated = cases["shadow-before"]["truth"]["identity"]
    observed = synthetic(case, discovered=[unrelated])
    score = score_semantic([case], input_records(observed), "M03.2")
    assert score["cases"][case["id"]]["expectation_satisfied"]
    incompatible = {**observed, "compatible": [unrelated]}
    score = score_semantic([case], input_records(incompatible), "M03.2")
    assert not score["cases"][case["id"]]["expectation_satisfied"]
    with pytest.raises(ValueError, match="duplicate candidate identity"):
        validate_observations(input_records({**observed, "discovered": [unrelated, unrelated]}), [case])
    positive = cases["same-name-member"]
    contradictory = synthetic(positive, compatible=[positive["truth"]["identity"], unrelated])
    score = score_semantic([positive], input_records(contradictory), "M03.2")
    assert score["domains"]["member"]["outside_proof_boundary"] == 1
    assert not score["cases"][positive["id"]]["expectation_satisfied"]


def test_production_request_exposes_only_query_source_and_environment(cases):
    case = cases["local-dispatch"]
    path = MANIFEST.parent / case["target"]
    original = adapter_request(case, path)
    changed = {**case, "truth": object(), "expectation": object(), "rationale": object(),
               "characteristics": object(), "fault": object(), "first_index": object()}
    assert original == adapter_request(changed, path)
    assert set(original) == {"project", "kind", "span", "assumptions"}
    assert set(case["query"]) == {"kind", "span"}
    assert source_module(original) is None
    member = cases["dotted-member"]
    assert source_module(adapter_request(member, MANIFEST.parent / member["target"])) == "pkg.leaf"


def test_legacy_scores_by_exact_case_population(cases):
    subset = [cases[id] for id in ("direct-call", "shadow-before")]
    target = subset[0]["truth"]["legacy"]["identity"]
    rows = [{"id": case["id"], "legacy": {"attempts": [{"selected": target, "origin": "explicit_project_binding"}]}}
            for case in subset]
    expected = {"correct": 1, "wrong": 1, "undetermined": 0, "name_based": 0, "unavailable": 0}
    assert score_legacy(subset, reversed(rows)) == expected
    with pytest.raises(ValueError, match="population"):
        score_legacy(subset, rows[:1])
    with pytest.raises(ValueError, match="duplicate legacy result"):
        score_legacy(subset, rows + rows[:1])
    with pytest.raises(ValueError, match="population"):
        score_legacy(subset, [*rows[:1], {**rows[1], "id": "unexpected"}])


def test_real_production_semantic_acceptance():
    report = run([])
    assert report["semantic"]["acceptance"] == "pass", report["semantic"]["domains"]
    assert report["semantic"]["measurement_scope"] == "full"
    assert report["execution_counts"] == {"completed": 33, "expected_index_failure": 2, "error": 0}
    domains = report["semantic"]["domains"]
    assert domains["provider"]["must_justify_satisfied"] == 1
    assert domains["member"]["must_justify_satisfied"] == 5
    assert domains["provider"]["ambiguous_exact"] == 2
    assert domains["call"]["deferred"] == domains["call"]["unavailable"] == 11
    assert sum(domain["active_unsatisfied"] for domain in domains.values()) == 0
    assert sum(domain["incorrect_justified"] for domain in domains.values()) == 0


@pytest.fixture(scope="module")
def lexical_cases():
    from benchmarks.semantic.lexical import load_lexical

    return {case["id"]: case for case in load_lexical()}


def lexical_execution(cases):
    from benchmarks.semantic.scoring import LEXICAL_REFERENCE_CORPUS

    return {**harness(cases), "corpus_sha256": LEXICAL_REFERENCE_CORPUS}


def lexical_observation(case, **overrides):
    record = synthetic(case, **overrides)
    if "lexical" in case:
        record["lexical"] = copy.deepcopy(case["lexical"])
    return record


def test_lexical_extension_preserves_base_ground_truth(cases, lexical_cases):
    import hashlib

    from benchmarks.precision.manifest import corpus_digest
    from benchmarks.semantic.lexical import lexical_digest
    from benchmarks.semantic.scoring import LEXICAL_REFERENCE_CORPUS

    assert corpus_digest(list(cases.values()), MANIFEST) == REFERENCE_CORPUS
    assert lexical_digest(list(lexical_cases.values())) == LEXICAL_REFERENCE_CORPUS
    assert len(lexical_cases) == 68
    assert sum(case["query"]["kind"] == "call" for case in lexical_cases.values()) == 44
    for id, original in cases.items():
        new = lexical_cases[id]
        assert original["truth"]["identity"] == new["truth"]["identity"]
        assert original["truth"]["runtime"] == new["truth"]["runtime"]
        if id != "legacy-external-finding":
            assert {key: value for key, value in new.items() if key != "lexical"} == original
    assert cases["legacy-external-finding"]["expectation"]["legacy_assessment"] == "target_contradicted"
    assert lexical_cases["legacy-external-finding"]["expectation"]["legacy_assessment"] == "binding_basis_invalidated"
    expected = {
        "legacy-0.173.0.json": "5de4608ccb45147ecd8a9b7621791dc6ad917be1861c4eac734bcdc4f411383d",
        "legacy-0.173.0-schema-2.json": "1311b62dfde91c77aecab3f535fd1f3677e5ed8c79f80624e96fc836f8c2696a",
        "mission-03.2-working-tree.json": "a73832721f3df37b4307ccd8d75a4340955885890466779989f1ddc77112287e",
        "mission-03.2.1-working-tree.json": "e89b9ac3b2ac5af41130c99a0efa1c21255984fe836c085128c265cc5a79dbd8",
    }
    for file, digest in expected.items():
        assert hashlib.sha256((MANIFEST.parent / "baselines" / file).read_bytes()).hexdigest() == digest


def test_m04_full_acceptance_demands_real_lexical_shapes(lexical_cases, cases):
    # Synthetic observations exercise the gate, independently of the Scanner run.
    population = list(lexical_cases.values())
    records = [lexical_observation(case) for case in population]
    result = score_semantic(population, input_records(*records), "M04",
                            lexical_execution(population), reference="M04")
    assert result["acceptance"] == "pass"
    calls = result["domains"]["call"]
    assert (calls["lexical_sites"], calls["lexical_contexts"], calls["must_justify_satisfied"]) == (43, 44, 16)

    # A perfect result on the older subset cannot grant full M04 acceptance.
    old = list(cases.values())
    subset = [{key: value for key, value in lexical_cases[id].items()} for id in cases]
    result = score_semantic(subset, input_records(*(lexical_observation(case) for case in subset)),
                            "M04", lexical_execution(subset), reference="M04")
    assert result["acceptance"] == "partial"
    result = score_semantic(old, input_records(*(synthetic(case) for case in old)), "M04", harness(old))
    assert result["acceptance"] == "partial"

    # Declining all lexical queries leaves every positive unsatisfied.
    for index, record in enumerate(records):
        if record["query"]["kind"] == "call":
            records[index] = {
                **record, "identity": None, "compatible": [], "decision": "unknown", "reason": "other",
            }
    result = score_semantic(population, input_records(*records), "M04",
                            lexical_execution(population), reference="M04")
    assert result["acceptance"] == "fail"
    assert result["domains"]["call"]["must_justify_unsatisfied"] == 16


def test_spelling_cannot_replace_identity_scope_or_context(lexical_cases):
    case = lexical_cases["shadow-before"]
    wrong_identity = {**case["truth"]["identity"], "file": "service.py"}
    wrong = lexical_observation(case, identity=wrong_identity, compatible=[wrong_identity])
    score = score_semantic([case], input_records(wrong), "M04", lexical_execution([case]), reference="M04")
    assert score["domains"]["call"]["wrong_identity"] == 1

    wrong_scope = lexical_observation(case)
    wrong_scope["lexical"]["scope"]["line"] = 2
    score = score_semantic([case], input_records(wrong_scope), "M04", lexical_execution([case]), reference="M04")
    assert score["domains"]["call"]["outside_proof_boundary"] == 1
    assert not score["cases"][case["id"]]["expectation_satisfied"]

    first, second = (lexical_cases[f"invocation-{which}"] for which in ("first", "second"))
    bad = lexical_observation(first)
    bad["lexical"]["context"] = second["lexical"]["context"]
    with pytest.raises(ValueError, match="invocation context"):
        validate_observations(input_records(bad), [first])


def test_tagged_builtins_and_source_only_adapter(lexical_cases):
    builtin = lexical_cases["builtin-int"]
    identity = builtin["truth"]["identity"]
    assert identity == {"kind": "builtin", "module": "builtins", "name": "int"}
    bad = lexical_observation(builtin, identity={**identity, "file": "app.py"})
    with pytest.raises(ValueError, match="expected fields"):
        validate_observations(input_records(bad), [builtin])
    case = lexical_cases["nested-enclosing"]
    request = adapter_request(case, MANIFEST.parent / case["target"])
    assert request["invocation_context"] == case["lexical"]["context"]
    assert "scope" not in request and "lookup" not in request and set(case["query"]) == {"kind", "span"}
    assert "identity" not in request and "expectation" not in request


def test_m04_real_scanner_characterizes_without_fabricating(lexical_cases):
    ids = ["builtin-int", "local-int", "html-parameter", "local-dispatch", "invocation-first",
           "invocation-second", "same-line-calls", "second-same-line", "simple-provider"]
    result = run(ids, reference="M04")
    assert result["execution_valid"]
    assert result["semantic"]["acceptance"] == "partial"
    assert result["semantic"]["local_result"] == "pass"
    rows = {row["id"]: row for row in result["cases"]}
    for id, model in [("builtin-int", "sanitizer_name_match"), ("local-int", "sanitizer_name_match"),
                      ("html-parameter", "html_transformation_match")]:
        assert model in {claim["model"] for claim in rows[id]["security_model"]["claims"]}
    assert rows["local-dispatch"]["legacy"]["bypasses"]
    calls = [rows[id] for id in ("invocation-first", "invocation-second")]
    assert calls[0]["query"] == calls[1]["query"]
    for row in calls:
        stacks = [obs["context"]["invocations"] for obs in row["legacy"]["attempts"]]
        assert {stack[0]["line"] for stack in stacks if stack} == {6, 7}
        evidence = row["production_evidence"]
        assert evidence["observation"]["decision"] == "unknown"
        assert evidence["observation"]["reason"] == "unknown_parameter"
        assert evidence["observation"]["lexical"]["context"] == row["lexical"]["context"]
        assert evidence["invocation_context_verified"] is False
    assert rows["same-line-calls"]["query"]["span"]["column"] == 0
    assert rows["second-same-line"]["query"]["span"]["column"] > 0
    assert rows["simple-provider"]["production_evidence"]["observation"]["decision"] == "justified"


def test_lexical_facts_can_precede_call_evidence(lexical_cases):
    case = lexical_cases["direct-call"]
    facts = lexical_observation(case, identity=None, compatible=[], decision="unavailable",
                                reason="proof_grade_resolver_not_available", legacy_assessment=None)
    score = score_semantic([case], input_records(facts), "M04", lexical_execution([case]), reference="M04")
    assert score["domains"]["call"]["lexical_facts_exact"] == 1
    assert score["domains"]["call"]["must_justify_unsatisfied"] == 1
    assert score["local_result"] == "unavailable"


@pytest.fixture
def invocation_selections(lexical_cases):
    cases = [lexical_cases[f"invocation-{which}"] for which in ("first", "second")]
    attempts = [
        {"span": case["query"]["span"],
         "context": {"detector": "COMMAND_INJECTION", "invocations": case["lexical"]["context"]["frames"]},
         "selected": case["truth"]["identity"], "origin": "explicit_project_binding"}
        for case in cases
    ]
    return cases, [{"id": case["id"], "legacy": {"attempts": copy.deepcopy(attempts)}} for case in cases]


def test_legacy_targets_are_scored_in_their_invocation_context(invocation_selections):
    cases, observations = invocation_selections
    metrics = score_legacy(cases, observations, reference="M04")
    assert (metrics["correct"], metrics["wrong"]) == (2, 0), metrics
    attribution = metrics["context_attribution"]
    assert {key: value for key, value in attribution.items() if key != "cases"} == {
        "matching": 2, "different": 2, "unattributable": 0, "no_applicable_observation": 0,
    }


def test_legacy_matching_context_preserves_attempt_multiplicity(invocation_selections):
    cases, observations = invocation_selections
    matching = observations[0]["legacy"]["attempts"][0]
    wrong = {**matching, "selected": cases[1]["truth"]["identity"]}
    observations[0]["legacy"]["attempts"].extend([matching, wrong])
    original = copy.deepcopy(observations)
    metrics = score_legacy(cases, observations, reference="M04")
    assert (metrics["correct"], metrics["wrong"]) == (3, 1)
    assert metrics["context_attribution"]["cases"]["invocation-first"]["matching"] == 3
    assert observations == original
    for row in observations:
        row["legacy"]["attempts"].reverse()
    assert score_legacy(reversed(cases), reversed(observations), reference="M04") == metrics


@pytest.mark.parametrize("shape, expected", [
    ("missing_context", "unattributable"),
    ("absent_stack", "unattributable"),
    ("empty_stack", "unattributable"),
    ("truncated_stack", "unattributable"),
    ("malformed_span", "unattributable"),
    ("reordered_stack", "different"),
    ("different_site", "different"),
])
def test_legacy_unmatched_observations_do_not_score(lexical_cases, shape, expected):
    case = lexical_cases["nested-enclosing"]
    span = dict(case["query"]["span"])
    frames = copy.deepcopy(case["lexical"]["context"]["frames"])
    context = {"invocations": frames}
    if shape == "missing_context":
        context = None
    elif shape == "absent_stack":
        context = {}
    elif shape == "empty_stack":
        frames.clear()
    elif shape == "truncated_stack":
        frames.pop()
    elif shape == "malformed_span":
        frames[0]["file"] = "../app.py"
    elif shape == "reordered_stack":
        frames.reverse()
    elif shape == "different_site":
        span["end_column"] += 1
    attempt = {"span": span, "context": context, "selected": case["truth"]["identity"],
               "origin": "candidate_backed"}
    rows = [{"id": case["id"], "legacy": {"attempts": [attempt]}}]
    metrics = score_legacy([case], rows, reference="M04")
    assert metrics["correct"] == metrics["wrong"] == metrics["name_based"] == 0
    assert metrics["unavailable"] == 1
    context_counts = metrics["context_attribution"]["cases"][case["id"]]
    assert context_counts[expected] == 1
    assert context_counts["no_applicable_observation"]
