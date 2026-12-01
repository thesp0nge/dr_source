"""M04-v2 separates semantic proof, target comparisons, and inference basis."""

import ast
import hashlib
import json
from collections import Counter
from enum import Enum
from pathlib import Path

from .lexical import load_lexical
from .manifest import MANIFEST, fields, identity_key, span_for, unique_object, validate_identity
from .scoring import (LEXICAL_REFERENCE_CORPUS, _attribute_legacy_attempt, _score_semantic,
                      _span_identity, keyed, ratio, score_semantic)


REFERENCE = "M04-v2"
OVERLAY = MANIFEST.with_name("m04-v2-assessments.json")
OVERLAY_SHA256 = "e3e76648bf0142154f22e48b0e8681502a53a7328227d4e8c6a9584f710b9112"


class Target(str, Enum):
    CONFIRMED = "confirmed"
    CONTRADICTED = "target_contradicted"
    UNDETERMINED = "undetermined"
    NO_APPLICABLE = "no_applicable_invocation_claim"
    NO_SELECTION = "no_selected_target"
    NO_OBSERVATION = "no_legacy_observation"


class Basis(str, Enum):
    INVALIDATED = "invalidated"
    ESTABLISHED = "established"
    UNDETERMINED = "undetermined"
    UNAVAILABLE = "unavailable"
    NOT_APPLICABLE = "not_applicable"


def digest(value):
    return hashlib.sha256(identity_key(value).encode("utf-8")).hexdigest()


def load_overlay():
    data = OVERLAY.read_bytes()
    if hashlib.sha256(data).hexdigest() != OVERLAY_SHA256:
        raise ValueError("M04-v2 assessment overlay digest changed")
    overlay = json.loads(data, object_pairs_hook=unique_object)
    fields(overlay, "version", "original_reference", "cases")
    expected = {case["id"] for case in load_lexical() if "lexical" in case}
    if (overlay["version"] != REFERENCE or overlay["original_reference"] != LEXICAL_REFERENCE_CORPUS
            or set(overlay["cases"]) != expected):
        raise ValueError("M04-v2 overlay reference or case population mismatch")
    for item in overlay["cases"].values():
        fields(item, "target", "basis", "rationale")
        Target(item["target"])
        Basis(item["basis"])
        if not isinstance(item["rationale"], str) or not item["rationale"].strip():
            raise ValueError("M04-v2 overlay requires a rationale")
    return overlay


def observation_receipt(row):
    """Commit to the ordered raw observation stream before assessment."""
    legacy = row["legacy"]
    streams = {key: legacy[key] for key in ("attempts", "bypasses", "diagnostics")}
    if any(not isinstance(stream, list) for stream in streams.values()):
        raise ValueError("invalid legacy observation stream")
    return {"execution": row["execution"], "span": legacy["span"],
            "counts": {key: len(stream) for key, stream in streams.items()},
            "sha256": digest(streams)}


def assess(case, row, semantic_valid, lexical_valid):
    evidence = row["production_evidence"]
    attempts = row["legacy"]["attempts"]
    claims = {}
    applicable = {}
    for index, attempt in enumerate(attempts):
        if not isinstance(attempt, dict) or _span_identity(attempt.get("span")) is None:
            raise ValueError("invalid legacy attempt span")
        stack = attempt.get("context", {}).get("invocations")
        if not isinstance(stack, list) or any(_span_identity(anchor) is None for anchor in stack):
            raise ValueError("invalid legacy invocation stack")
        if attempt["selected"] is None:
            continue
        validate_identity(attempt["selected"], "call")
        claims[index] = attempt
        if _attribute_legacy_attempt(case, attempt) == "matching":
            applicable[index] = attempt

    observed = attempts or row["legacy"]["bypasses"] or row["legacy"]["diagnostics"]
    target = Target.NO_OBSERVATION
    basis = Basis.UNAVAILABLE
    if observed:
        target = Target.NO_SELECTION
        basis = Basis.NOT_APPLICABLE
    if claims:
        target = Target.NO_APPLICABLE
        basis = Basis.UNDETERMINED
    if applicable:
        target = Target.UNDETERMINED
        if semantic_valid:
            observation = evidence["observation"]
            if observation["decision"] == "unbound":
                target = Target.CONTRADICTED
            elif observation["decision"] == "justified":
                agreements = {attempt["selected"] == observation["identity"] for attempt in applicable.values()}
                if agreements == {True}:
                    target = Target.CONFIRMED
                elif agreements == {False}:
                    target = Target.CONTRADICTED

    basis_indices = []
    basis_reason = "no_independent_binding_basis"
    if lexical_valid and evidence["structural_lookup"] == "local":
        basis_indices = [index for index, attempt in claims.items()
                         if attempt["origin"] == "explicit_project_binding"
                         and _span_identity(attempt["span"]) == _span_identity(case["query"]["span"])]
        if basis_indices:
            basis = Basis.INVALIDATED
            basis_reason = "whole_block_local_excludes_module_import_basis"
    if (lexical_valid and semantic_valid and evidence["observation"]["reason"] == "unverified_external_provider"
            and evidence["imports"]):
        site = evidence["imports"][-1]
        local_name = site["alias"] or site["member"] or site["module"].split(".")[0]
        if site["span"] == evidence["origin"] and local_name == evidence["name"]:
            excluded = [index for index, attempt in applicable.items() if attempt["origin"] == "candidate_backed"]
            if excluded:
                basis = Basis.INVALIDATED
                basis_indices = excluded
                basis_reason = "explicit_external_import_excludes_name_inference"

    return {
        "target": {"status": target.value, "attempts": list(applicable),
                   "selected_attempts": list(claims)},
        "basis": {"status": basis.value, "attempts": basis_indices, "reason": basis_reason},
    }


def lexical_provenance(case, row):
    evidence = row["production_evidence"]
    if not evidence:
        return False
    observation = evidence["observation"]
    scope = evidence["scope"]
    lexical = observation["lexical"]
    if (scope is None or lexical is None or scope["file"] != case["query"]["span"]["file"]
            or lexical["scope"] != {key: scope[key] for key in ("kind", "line", "column")}
            or lexical["lookup"] != evidence["structural_lookup"] and not (
                lexical["lookup"] == "builtin" and evidence["structural_lookup"] == "module"
                and evidence["builtin_fallback"] and evidence["builtin_spelling"]
                and observation["decision"] == "justified"
                and observation["identity"]["kind"] == "builtin")):
        return False
    fixture = MANIFEST.parent / case["target"]
    content = (fixture / scope["file"]).read_bytes()
    source_digest = hashlib.sha256(content).hexdigest()
    return (lexical == case["lexical"] and scope["sha256"] == source_digest
            and scope["file"] in completed_sources(row))


def completed_sources(row):
    index = row["legacy"]["index_facts"]
    return (set(index["expected_files"]) & set(index["acknowledged_files"])
            & set(index["successful_files"]) & set(row["harness_evidence"]["index_order"]))


def statement_prefix(file, body, site):
    """Check that the call is directly evaluated by a statement in this body."""
    for position, stmt in enumerate(body):
        if isinstance(stmt, (ast.Expr, ast.Return, ast.Assign)):
            call = stmt.value
            if isinstance(call, ast.Call) and span_for(file, call) == site:
                return body[:position], call
    return None, None


def scope_span(scope):
    return {key: value for key, value in scope.items() if key not in ("kind", "sha256")}


def checked_prefix(case, evidence, tree, source_digest):
    """Validate frame edges by exact body membership and statement order."""
    scope = evidence["scope"]
    file = case["query"]["span"]["file"]
    frames = evidence["verified_frames"]
    anchors = case["lexical"]["context"]["frames"]
    proof = evidence["observation"]["decision"] in ("justified", "unbound")
    if ([frame["anchor"] for frame in frames] != anchors[:len(frames)]
            or evidence["invocation_context_verified"] is not (proof and bool(anchors))):
        return None
    definitions = {identity_key(span_for(file, node)): node
                   for node in ast.walk(tree) if isinstance(node, ast.FunctionDef)}
    prefix = []
    body = tree.body
    for frame in frames:
        entered = frame["scope"]
        callee = definitions.get(identity_key(scope_span(entered)))
        before, call = statement_prefix(file, body, frame["anchor"])
        if (callee is None or entered["kind"] != "function" or entered["sha256"] != source_digest
                or call is None or call.args or call.keywords):
            return None
        prefix.extend(before)
        body = callee.body
    reported = evidence["prefix_operations"]
    if proof:
        if len(frames) != len(anchors) or (frames[-1]["scope"] != scope if frames else scope["kind"] != "module"):
            return None
        before, call = statement_prefix(file, body, case["query"]["span"])
        if call is None:
            return None
        prefix.extend(before)
    else:
        # A decline can stop partway through the current body.
        remaining = len(reported) - len(prefix)
        if remaining < 0:
            return None
        prefix.extend(body[:remaining])
    return prefix if [span_for(file, stmt) for stmt in prefix] == reported else None


def recorded_imports(file, prefix):
    imports = []
    for stmt in prefix:
        if not isinstance(stmt, (ast.Import, ast.ImportFrom)):
            continue
        if len(stmt.names) != 1 or isinstance(stmt, ast.ImportFrom) and (stmt.level or not stmt.module):
            return None
        alias, = stmt.names
        module, member = (stmt.module, alias.name) if isinstance(stmt, ast.ImportFrom) else (alias.name, None)
        imports.append({"span": span_for(file, stmt), "module": module, "member": member, "alias": alias.asname})
    return imports


def import_dependencies(fixture, root, imports):
    """Check ordinary fixture layout without choosing between competing providers."""
    required = set()
    for site in imports:
        parts = site["module"].split(".")
        if not all(part.isidentifier() for part in parts):
            return None
        for depth in range(1, len(parts) + 1):
            base = root.joinpath(*parts[:depth])
            package = base / "__init__.py"
            module = base.with_suffix(".py")
            present = [path for path in (package, module) if (fixture / path).is_file()]
            if len(present) != 1 or depth < len(parts) and present[0] != package:
                return None
            required.add(present[0].as_posix())
    return required


def call_provenance(case, row):
    evidence = row["production_evidence"]
    observation = evidence["observation"]
    scope = evidence["scope"]
    file = case["query"]["span"]["file"]
    fixture = MANIFEST.parent / case["target"]
    content = (fixture / file).read_bytes()
    source_digest = hashlib.sha256(content).hexdigest()
    prefix = checked_prefix(case, evidence, ast.parse(content), source_digest)
    if prefix is None or evidence["imports"] != recorded_imports(file, prefix):
        return False
    if observation["decision"] not in ("justified", "unbound"):
        return True

    environment = evidence["declared_call_environment"]
    root = Path(case["assumptions"]["import_root"])
    imports = import_dependencies(fixture, root, evidence["imports"])
    required = set(evidence["required_files"])
    identity = observation["identity"] or {}
    return (
        imports is not None
        and scope["file"] == file and scope["sha256"] == source_digest
        and ({file, identity.get("file", file)} | imports) <= required
        and required <= completed_sources(row)
        and environment["ordinary_single_root"] is True
        and environment["ordinary_builtins"] is True
        and environment["requester_entry"] == "fresh_top_level"
        and environment["root"] == root.as_posix()
    )


def score_contract(cases, observations, execution, results, receipts, *, original=None, submitted=None):
    """Evaluate the frozen M04 proof requirements with independent legacy dimensions."""
    overlay = load_overlay()
    recomputed = score_semantic(cases, observations, "M04", execution, reference="M04")
    if original is not None and original != recomputed:
        raise ValueError("supplied original M04 score disagrees with scored evidence")
    original = recomputed
    semantic = _score_semantic(cases, observations, "M04", execution, reference="M04", require_legacy=False)
    population = keyed(cases, "case")
    raw = keyed(results, "raw observation")
    if raw.keys() != population.keys():
        raise ValueError("raw observation population mismatch")
    call_ids = {case["id"] for case in cases if "lexical" in case}
    if receipts.keys() != call_ids or submitted is not None and submitted.keys() != call_ids:
        raise ValueError("M04-v2 assessment or observation receipt population mismatch")
    supplied = keyed(observations["observations"], "semantic observation")
    rows = {}
    for id, case in sorted(population.items()):
        row = raw[id]
        evidence = row["production_evidence"]
        errors = row["harness_evidence"]["errors"]
        status = ("error" if any(not error["injected"] for error in errors) else
                  "expected_index_failure" if errors else "completed")
        if (row["execution"] != status or row["execution_errors"] != errors
                or row["query"] != case["query"] or (evidence and evidence["observation"]) != supplied.get(id)
                or row["harness_evidence"] != execution["cases"].get(id)):
            raise ValueError(f"{id}: inconsistent observation or harness evidence")
        verdict = {"semantic_satisfied": semantic["cases"][id]["expectation_satisfied"],
                   "original_satisfied": original["cases"][id]["expectation_satisfied"]}
        if id in call_ids:
            if (receipts[id] != observation_receipt(row) or row["legacy"]["span"] != case["query"]["span"]):
                raise ValueError(f"{id}: legacy observation receipt mismatch")
            lexical_valid = lexical_provenance(case, row)
            verdict["semantic_satisfied"] &= lexical_valid and call_provenance(case, row)
            assessment = assess(case, row, verdict["semantic_satisfied"], lexical_valid)
            if submitted is not None and submitted[id] != assessment:
                raise ValueError(f"{id}: assessment references or status disagree with raw evidence")
            expected = overlay["cases"][id]
            verdict.update(assessment, expected=expected, observation_receipt=receipts[id],
                           target_satisfied=assessment["target"]["status"] == expected["target"]
                           and row["execution"] == "completed",
                           basis_satisfied=assessment["basis"]["status"] == expected["basis"]
                           and row["execution"] == "completed")
        rows[id] = verdict

    full = semantic["measurement_scope"] == "full"
    dimensions = {}
    for dimension, ids in (("semantic", rows.keys()), ("target", call_ids), ("basis", call_ids)):
        failures = sorted(id for id in ids if not rows[id][f"{dimension}_satisfied"])
        dimensions[dimension] = {"acceptance": "partial" if not full else
                                 "fail" if failures or semantic["missing_execution_case_ids"] else "pass",
                                 "unsatisfied": failures}
    if full and semantic["acceptance"] != "pass":
        dimensions["semantic"]["acceptance"] = semantic["acceptance"]
    target_counts = Counter(rows[id]["target"]["status"] for id in call_ids)
    basis_counts = Counter(rows[id]["basis"]["status"] for id in call_ids)
    applicable = sum(target_counts[item.value] for item in (Target.CONFIRMED, Target.CONTRADICTED, Target.UNDETERMINED))
    determined = target_counts[Target.CONFIRMED.value] + target_counts[Target.CONTRADICTED.value]
    return {
        "version": REFERENCE, "reference_sha256": digest([REFERENCE, LEXICAL_REFERENCE_CORPUS, OVERLAY_SHA256]),
        "original_reference_sha256": LEXICAL_REFERENCE_CORPUS, "overlay_sha256": OVERLAY_SHA256,
        "acceptance": "invalid_execution" if semantic["acceptance"] == "invalid_execution" else
        "partial" if not full else "pass" if all(item["acceptance"] == "pass" for item in dimensions.values()) else "fail",
        "dimensions": dimensions, "semantic_domains": semantic["domains"],
        "original_acceptance": original["acceptance"],
        "original_unsatisfied": sorted(id for id, verdict in rows.items() if not verdict["original_satisfied"]),
        "target_metrics": {"counts": {item.value: target_counts[item.value] for item in Target},
                           "applicable": applicable, "determined": determined,
                           "applicable_coverage": ratio(applicable, len(call_ids)),
                           "confirmation_rate": ratio(target_counts[Target.CONFIRMED.value], determined),
                           "confirmed_per_applicable": ratio(target_counts[Target.CONFIRMED.value], applicable)},
        "basis_metrics": {"counts": {item.value: basis_counts[item.value] for item in Basis},
                          "determined_coverage": ratio(basis_counts[Basis.INVALIDATED.value]
                                                       + basis_counts[Basis.ESTABLISHED.value], len(call_ids))},
        "cases": rows,
    }
