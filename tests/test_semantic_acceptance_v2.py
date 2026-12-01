"""Regression controls for the separately versioned M04 acceptance."""

import json
from copy import deepcopy

import pytest

from benchmarks.semantic import acceptance, scoring
from benchmarks.semantic.lexical import load_lexical
from benchmarks.semantic.runner import observe_case, run


def test_static_claim_does_not_require_a_fabricated_invocation():
    report = run(["bare-local-annotation", "global-rebind-before-invoke"], reference="M04-v2")
    contract = report["acceptance_contract"]
    assert contract["acceptance"] == "partial"
    local = contract["cases"]["bare-local-annotation"]
    global_case = contract["cases"]["global-rebind-before-invoke"]
    for row in (local, global_case):
        assert row["semantic_satisfied"]
        assert not row["original_satisfied"]
        assert row["target"]["status"] == "no_applicable_invocation_claim"
    assert local["basis"]["status"] == "invalidated"
    assert global_case["basis"]["status"] == "undetermined"


@pytest.fixture(scope="module")
def observed():
    return run([], reference="M04-v2")


@pytest.fixture
def input_data(observed):
    rows = deepcopy(observed["cases"])
    observations = {"schema_version": 2, "observations": [
        row["production_evidence"]["observation"] for row in rows
    ]}
    execution = {"corpus_sha256": observed["metadata"]["corpus_sha256"],
                 "cases": {row["id"]: row["harness_evidence"] for row in rows}}
    receipts = {key: deepcopy(row["observation_receipt"])
                for key, row in observed["acceptance_contract"]["cases"].items() if "target" in row}
    return load_lexical(), observations, execution, rows, receipts


def row_for(data, id):
    return next(row for row in data[3] if row["id"] == id)


def test_full_reference_reports_original_failure_and_independent_passes(observed):
    result = observed["acceptance_contract"]
    assert observed["semantic"]["acceptance"] == result["original_acceptance"] == "fail"
    assert len(result["original_unsatisfied"]) == 12
    assert result["acceptance"] == "pass"
    assert {dimension["acceptance"] for dimension in result["dimensions"].values()} == {"pass"}
    assert result["target_metrics"]["applicable"] == 15
    assert result["target_metrics"]["counts"]["confirmed"] == 4
    assert result["basis_metrics"]["counts"]["invalidated"] == 12


@pytest.mark.parametrize("damage", ["identity", "coverage", "environment", "reordered_frames",
                                    "fabricated_frame", "unverified_frame", "missing", "all_unknown"])
def test_correct_legacy_evidence_cannot_cover_invalid_semantic_proofs(input_data, damage):
    evidence = row_for(input_data, "nested-enclosing")["production_evidence"]
    observation = evidence["observation"]
    if damage == "identity":
        observation["identity"] = {**observation["identity"], "name": "unrelated"}
        observation["compatible"] = [observation["identity"]]
    elif damage == "coverage":
        observation["coverage"]["indexing"] = "incomplete"
    elif damage == "environment":
        evidence["declared_call_environment"]["ordinary_builtins"] = False
    elif damage == "reordered_frames":
        evidence["verified_frames"].reverse()
    elif damage == "fabricated_frame":
        evidence["verified_frames"][0]["scope"]["end_column"] += 1
    elif damage == "unverified_frame":
        evidence["invocation_context_verified"] = False
    elif damage == "missing":
        row_for(input_data, "nested-enclosing")["production_evidence"] = None
        input_data[1]["observations"].remove(observation)
    elif damage == "all_unknown":
        for item in input_data[1]["observations"]:
            item.update(decision="unknown", reason="incomplete_registration",
                        identity=None, compatible=[], provider=None)
            item.update(legacy_assessment=None)
    result = acceptance.score_contract(*input_data)
    assert result["acceptance"] == "fail"
    assert "nested-enclosing" in result["dimensions"]["semantic"]["unsatisfied"]


def test_rejects_removed_attempt_despite_preserved_comparison(input_data):
    row_for(input_data, "direct-call")["legacy"]["attempts"].pop()
    with pytest.raises(ValueError, match="receipt mismatch"):
        acceptance.score_contract(*input_data)


def test_mixed_applicable_targets_are_undetermined(input_data):
    row = row_for(input_data, "direct-call")
    attempt = row["legacy"]["attempts"][0]
    attempt["selected"] = {**attempt["selected"], "file": "peer.py"}
    input_data[4]["direct-call"] = acceptance.observation_receipt(row)
    result = acceptance.score_contract(*input_data)
    assert result["cases"]["direct-call"]["target"]["status"] == "undetermined"
    assert result["dimensions"]["target"]["unsatisfied"] == ["direct-call"]


def test_rejects_missing_instrumentation_receipt(input_data):
    del input_data[4]["parameter-shadow"]
    with pytest.raises(ValueError, match="receipt population"):
        acceptance.score_contract(*input_data)


@pytest.mark.parametrize("damage", ["reference", "status"])
def test_recomputes_assessment_claims(input_data, observed, damage):
    submitted = {id: {key: deepcopy(row[key]) for key in ("target", "basis")}
                 for id, row in observed["acceptance_contract"]["cases"].items() if "target" in row}
    if damage == "reference":
        submitted["bare-local-annotation"]["basis"]["attempts"].append(1000)
    else:
        submitted["global-rebind-before-invoke"]["basis"]["status"] = "invalidated"
    with pytest.raises(ValueError, match="disagree with raw evidence"):
        acceptance.score_contract(*input_data, submitted=submitted)


def test_matching_legacy_invocation_cannot_count_as_unavailable(input_data):
    row = row_for(input_data, "global-import-after-def")
    row["legacy"]["attempts"][0]["context"]["invocations"] = row["lexical"]["context"]["frames"]
    input_data[4][row["id"]] = acceptance.observation_receipt(row)
    result = acceptance.score_contract(*input_data)
    target = result["cases"][row["id"]]["target"]
    assert target["status"] == "confirmed"
    assert target["attempts"] == [0]
    assert result["dimensions"]["target"]["unsatisfied"] == [row["id"]]


@pytest.mark.parametrize("damage", ["missing", "fabricated"])
def test_requires_independent_index_fault_receipt(input_data, damage):
    faulty = next(row for row in input_data[3] if row["execution"] == "expected_index_failure")
    if damage == "missing":
        del input_data[2]["cases"][faulty["id"]]
        match = "inconsistent observation or harness"
    else:
        faulty["harness_evidence"]["fault"]["file"] = "app.py"
        match = "fault evidence does not match"
    with pytest.raises(ValueError, match=match):
        acceptance.score_contract(*input_data)


def test_missing_observations_do_not_satisfy_unavailable_comparison(input_data):
    row = row_for(input_data, "bare-local-annotation")
    row["legacy"].update(attempts=[], bypasses=[], diagnostics=[])
    input_data[4][row["id"]] = acceptance.observation_receipt(row)
    result = acceptance.score_contract(*input_data)
    assert result["cases"][row["id"]]["target"]["status"] == "no_legacy_observation"
    assert row["id"] in result["dimensions"]["target"]["unsatisfied"]


def test_overlay_is_pinned(monkeypatch, tmp_path):
    changed = tmp_path / "overlay.json"
    changed.write_bytes(acceptance.OVERLAY.read_bytes() + b"\n")
    monkeypatch.setattr(acceptance, "OVERLAY", changed)
    with pytest.raises(ValueError, match="overlay digest changed"):
        acceptance.load_overlay()


def test_original_corpus_is_pinned(monkeypatch, input_data):
    monkeypatch.setattr(scoring, "lexical_digest", lambda cases: "changed")
    with pytest.raises(ValueError, match="lexical manifest or fixture digest changed"):
        acceptance.score_contract(*input_data)


def test_reordered_legacy_anchors_do_not_match_declared_context(input_data):
    case = next(case for case in input_data[0] if case["id"] == "nested-enclosing")
    row = row_for(input_data, case["id"])
    declaration = row["production_evidence"]["observation"]["identity"]
    anchors = case["lexical"]["context"]["frames"]
    row["legacy"]["attempts"] = [
        {"span": case["query"]["span"], "context": {"invocations": list(reversed(anchors))},
         "selected": declaration, "origin": "candidate_backed"}
    ]
    assert acceptance.assess(case, row, True, True)["target"]["status"] == "no_applicable_invocation_claim"
    row["legacy"]["attempts"][0]["context"]["invocations"] = anchors
    assert acceptance.assess(case, row, True, True)["target"]["status"] == "confirmed"


def test_binding_basis_remains_independent_of_reaching_value(input_data):
    row = row_for(input_data, "bare-local-annotation")
    row["production_evidence"]["observation"]["coverage"]["indexing"] = "incomplete"
    result = acceptance.score_contract(*input_data)
    verdict = result["cases"][row["id"]]
    assert not verdict["semantic_satisfied"]
    assert verdict["basis_satisfied"]
    assert verdict["basis"]["status"] == "invalidated"


@pytest.fixture(scope="module")
def approved_measurement():
    path = acceptance.MANIFEST.parent / "baselines/mission-04.4-working-tree.json"
    return json.loads(path.read_bytes())


def approved_case(report, id):
    case = next(case for case in load_lexical() if case["id"] == id)
    row = next(row for row in report["cases"] if row["id"] == id)
    return case, deepcopy(row)


@pytest.mark.parametrize("damage", ["none", "existing_declaration", "reordered"])
def test_nested_frame_edges(approved_measurement, damage):
    case, row = approved_case(approved_measurement, "nested-enclosing")
    evidence = row["production_evidence"]
    frames = evidence["verified_frames"]
    if damage == "existing_declaration":
        assert evidence["target_scope"]["line"] == 2  # render, a real but incorrect first callee
        frames[0]["scope"] = evidence["target_scope"]
    elif damage == "reordered":
        frames.reverse()
    assert acceptance.call_provenance(case, row) is (damage == "none")


@pytest.mark.parametrize("damage", ["none", "required", "receipts", "both", "import", "import_and_prefix"])
def test_multiple_import_provenance(approved_measurement, damage):
    case, row = approved_case(approved_measurement, "global-rebind-before-invoke")
    evidence = row["production_evidence"]
    if damage in ("required", "both"):
        evidence["required_files"].remove("service.py")
    if damage in ("receipts", "both"):
        for key in ("acknowledged_files", "successful_files"):
            row["legacy"]["index_facts"][key].remove("service.py")
    if damage in ("import", "import_and_prefix"):
        removed = evidence["imports"].pop(0)
        if damage == "import_and_prefix":
            evidence["prefix_operations"].remove(removed["span"])
    assert acceptance.call_provenance(case, row) is (damage == "none")


@pytest.mark.parametrize("key", ["acknowledged_files", "successful_files", "expected_files"])
def test_lexical_basis_requires_registered_source(approved_measurement, key):
    case, row = approved_case(approved_measurement, "parameter-shadow")
    assert acceptance.lexical_provenance(case, row)
    row["legacy"]["index_facts"][key].remove("app.py")
    assert not acceptance.lexical_provenance(case, row)


def test_inconsistent_original_verdict_is_rejected(input_data, observed):
    spoofed = {**observed["semantic"], "acceptance": "pass"}
    with pytest.raises(ValueError, match="supplied original M04 score disagrees"):
        acceptance.score_contract(*input_data, original=spoofed)


@pytest.mark.parametrize("omit_initializer", [False, True])
def test_real_dotted_import_requires_package_initializer(tmp_path, omit_initializer):
    cases = {case["id"]: case for case in load_lexical()}
    case = {**cases["direct-call"], "target": cases["dotted-member"]["target"]}
    fixture = acceptance.MANIFEST.parent / case["target"]
    row = observe_case(case, fixture, tmp_path / "scan")
    evidence = row["production_evidence"]
    assert row["execution"] == "completed"
    assert evidence["observation"]["decision"] == "justified"
    assert evidence["observation"]["identity"]["file"] == "pkg/leaf.py"
    assert evidence["required_files"] == ["app.py", "pkg/__init__.py", "pkg/leaf.py"]
    if omit_initializer:
        evidence["required_files"].remove("pkg/__init__.py")
        for key in ("successful_files", "acknowledged_files"):
            row["legacy"]["index_facts"][key].remove("pkg/__init__.py")
    assert acceptance.call_provenance(case, row) is not omit_initializer
