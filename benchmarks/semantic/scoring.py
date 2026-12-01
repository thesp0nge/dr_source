"""Validate semantic observations and score independently labeled queries."""

from collections import Counter

from benchmarks.precision.manifest import corpus_digest

from .lexical import lexical_digest, load_lexical
from .manifest import (ASSESSMENTS, DECISIONS, KINDS, MANIFEST, MISSIONS, REASONS,
                       SPAN_FIELDS, STAGES, fields, identity_key, load_manifest, nonempty,
                       relative_path, validate_candidates, validate_identity)

SCHEMA_VERSION = 2
REFERENCE_CORPUS = "abe66b70a8ce964c01d67c6b7c1d4d1ae6a320bad4fcb4626dacf5d216da13d3"
LEXICAL_REFERENCE_CORPUS = "f53a97d79ea82b31fb7a7fea3e76111611ac265a1d75534797ccb8b98101002e"
ERROR_STAGES = (*STAGES, "index", "analysis", "scan", "selection", "setup", "control",
                "timeout", "python_input_error", "engine_error", "engine_warning")
LIMITATIONS = ("informational", "missing_evidence", "unsupported_semantics",
               "resource_exhaustion", "proof_blocker")


def keyed(records, label):
    result = {}
    for record in records:
        id = record.get("id") if isinstance(record, dict) else None
        if not nonempty(id) or id in result:
            raise ValueError(f"invalid or duplicate {label} ID: {id!r}")
        result[id] = record
    return result


def validate_errors(errors, case):
    if not isinstance(errors, list):
        raise ValueError(f"{case['id']}: expected execution error list")
    for error in errors:
        fields(error, "stage", "file", "reason", "injected")
        stage = error["stage"]
        if (stage not in ERROR_STAGES or not nonempty(error["reason"])
                or type(error["injected"]) is not bool or error["injected"] != (stage in STAGES)):
            raise ValueError(f"{case['id']}: invalid execution error")
        if error["file"] is not None:
            path = relative_path(error["file"])
            if not (MANIFEST.parent / case["target"] / path).is_file():
                raise ValueError(f"{case['id']}: execution error references an unknown fixture file")
        if error["injected"] and case["fault"] != {"file": error["file"], "stage": stage}:
            raise ValueError(f"{case['id']}: undeclared injected error")


def validate_execution(payload, cases, digest=REFERENCE_CORPUS):
    """Validate independent harness receipts, never semantic self-reports."""
    if payload is None:
        return {}
    fields(payload, "corpus_sha256", "cases")
    if payload["corpus_sha256"] != digest:
        raise ValueError("harness corpus digest does not match the reference")
    indexed = payload["cases"]
    if not isinstance(indexed, dict) or indexed.keys() - cases.keys():
        raise ValueError("invalid or unknown execution-evidence case ID")
    for id, receipt in indexed.items():
        fields(receipt, "errors", "fault", "index_order")
        case = cases[id]
        validate_errors(receipt["errors"], case)
        order = receipt["index_order"]
        if not isinstance(order, list):
            raise ValueError(f"{id}: invalid index order")
        for file in order:
            path = relative_path(file)
            if not (MANIFEST.parent / case["target"] / path).is_file():
                raise ValueError(f"{id}: index order references an unknown fixture file")
        if len(order) != len(set(order)):
            raise ValueError(f"{id}: duplicate indexing path")
        fault = receipt["fault"]
        if fault is not None:
            fields(fault, "file", "stage", "triggered", "registration", "acknowledged")
            if (case["fault"] != {"file": fault["file"], "stage": fault["stage"]}
                    or type(fault["triggered"]) is not bool or type(fault["acknowledged"]) is not bool
                    or fault["registration"] not in ("absent", "partial", "other")):
                raise ValueError(f"{id}: fault evidence does not match declared control")
    return indexed


def verify_controls(case, receipt):
    if receipt is None:
        return False
    if case["first_index"] is not None and receipt["index_order"][:1] != [case["first_index"]]:
        return False
    if case["fault"] is None:
        return True
    fault = receipt["fault"]
    expected = "absent" if case["fault"]["stage"] == "before-registration" else "partial"
    return (fault is not None and fault["triggered"] and not fault["acknowledged"]
            and fault["registration"] == expected and fault["file"] in receipt["index_order"]
            and sum(err["injected"] for err in receipt["errors"]) == 1)


def validate_observations(payload, cases):
    fields(payload, "schema_version", "observations")
    if type(payload["schema_version"]) is not int or payload["schema_version"] != SCHEMA_VERSION:
        raise ValueError("unsupported observation schema")
    if not isinstance(payload["observations"], list):
        raise ValueError("observations must be a list")
    by_id = keyed(cases, "case")
    results = keyed(payload["observations"], "observation")
    if results.keys() - by_id.keys():
        raise ValueError("unknown observation case ID")
    for id, record in results.items():
        case = by_id[id]
        lexical_fields = ("lexical",) if "lexical" in case else ()
        fields(record, "id", "query", "decision", "identity", "provider", "discovered",
               "compatible", "reason", "detail", "legacy_assessment", "coverage", "execution_errors",
               *lexical_fields)
        if identity_key(record["query"]) != identity_key(case["query"]):
            raise ValueError(f"{id}: observation query kind or span mismatch")
        kind = case["query"]["kind"]
        decision = record["decision"]
        if (decision not in (*DECISIONS, "unavailable")
                or record["legacy_assessment"] not in (*ASSESSMENTS, None)):
            raise ValueError(f"{id}: invalid decision or legacy assessment")
        if lexical_fields:
            lexical = record["lexical"]
            # A frontend can expose lexical facts before it can establish a
            # reaching value or call decision.
            if lexical is not None or decision in ("justified", "unbound"):
                fields(lexical, "scope", "lookup", "context")
                fields(lexical["scope"], "kind", "line", "column")
                if (lexical["scope"]["kind"] not in ("module", "function", "class")
                        or type(lexical["scope"]["line"]) is not int or lexical["scope"]["line"] < 1
                        or type(lexical["scope"]["column"]) is not int or lexical["scope"]["column"] < 0
                        or lexical["lookup"] not in ("module", "local", "enclosing", "class", "builtin", "global")
                        or identity_key(lexical["context"]) != identity_key(case["lexical"]["context"])):
                    raise ValueError(f"{id}: invalid lexical scope, lookup or invocation context")
        allowed = (*REASONS["unknown"], "resource_exhaustion", "other") if decision == "unknown" else (
            (*REASONS["unsupported"], "other") if decision == "unsupported" else
            ("proof_grade_resolver_not_available",) if decision == "unavailable" else REASONS[decision])
        if kind == "call":
            if decision == "unknown":
                allowed += ("incomplete_registration", "source_changed", "unverifiable_source",
                            "unestablished_environment", "unknown_callable_value", "unsupported_execution_prefix",
                            "unverified_exported_member", "module_collision", "competing_interpreter_provider",
                            "lexical_resource_exhaustion", "lexical_facts_unavailable", "call_span_not_indexed",
                            "unsupported_annotation_scope", "unsupported_type_parameter_scope",
                            "unsupported_callable_expression", "special_class_capture", "private_name_mangling",
                            "unclassified_binding", "unverified_nonlocal_owner", "unverified_ast_shape")
            elif decision == "unsupported":
                allowed += ("unsupported_definition", "unsupported_execution_prefix",
                            "unsupported_callable_expression", "unsupported_type_parameter_scope",
                            "unsupported_annotation_scope")
        if record["reason"] not in allowed or (record["detail"] is not None and not nonempty(record["detail"])):
            raise ValueError(f"{id}: invalid decision reason or detail")
        if (decision == "justified") != (record["identity"] is not None):
            raise ValueError(f"{id}: only justified decisions have an identity")
        if record["identity"] is not None:
            validate_identity(record["identity"], kind)
        if (decision == "justified" and kind == "member") != (record["provider"] is not None):
            raise ValueError(f"{id}: a justified member requires its provider identity")
        if record["provider"] is not None:
            validate_identity(record["provider"], "provider")
        for category in ("discovered", "compatible"):
            validate_candidates(record[category], kind)
        if decision == "ambiguous" and len(record["compatible"]) < 2:
            raise ValueError(f"{id}: ambiguous decision needs competing compatible alternatives")
        coverage = record["coverage"]
        fields(coverage, "indexing", "import_environment", "limitations")
        if (coverage["indexing"] not in ("complete", "incomplete", "unavailable")
                or coverage["import_environment"] not in ("established", "unknown", "unavailable", "not_required")
                or not isinstance(coverage["limitations"], list)):
            raise ValueError(f"{id}: invalid coverage")
        for item in coverage["limitations"]:
            fields(item, "kind", "relevant", "detail")
            if (item["kind"] not in LIMITATIONS or type(item["relevant"]) is not bool
                    or not nonempty(item["detail"]) or item["kind"] == "proof_blocker" and not item["relevant"]):
                raise ValueError(f"{id}: invalid coverage limitation")
        validate_errors(record["execution_errors"], case)
    return results


def ratio(numerator, denominator):
    return numerator / denominator if denominator else None


def score_semantic(cases, payload, mission, execution=None, *, reference="M03.2"):
    return _score_semantic(cases, payload, mission, execution, reference=reference, require_legacy=True)


def _score_semantic(cases, payload, mission, execution, *, reference, require_legacy):
    if mission not in MISSIONS or reference not in MISSIONS:
        raise ValueError("unknown mission or reference")
    supplied = keyed(cases, "case")
    canonical_cases = load_manifest(MANIFEST)
    if corpus_digest(canonical_cases, MANIFEST) != REFERENCE_CORPUS:
        raise ValueError("reference manifest or fixture digest changed")
    digest = REFERENCE_CORPUS
    if reference == "M04":
        canonical_cases = load_lexical(canonical_cases)
        digest = LEXICAL_REFERENCE_CORPUS
        if lexical_digest(canonical_cases) != digest:
            raise ValueError("lexical manifest or fixture digest changed")
    canonical = keyed(canonical_cases, "reference case")
    if any(case != canonical.get(id) for id, case in supplied.items()):
        raise ValueError("unexpected or changed case in scoring population")
    full = supplied.keys() == canonical.keys() and mission == reference
    observations = validate_observations(payload, supplied.values())
    harness = validate_execution(execution, supplied, digest)
    counts = {kind: Counter() for kind in KINDS}
    reasons = {kind: {key: Counter() for key in ("unknown", "unsupported", "unavailable")} for kind in KINDS}
    rows = {}
    for id, case in sorted(supplied.items()):
        kind = case["query"]["kind"]
        expected = case["expectation"]
        active = MISSIONS[expected["mission"]] <= MISSIONS[mission]
        positive = expected["decision"] == "justified"
        record = observations.get(id)
        decision = record["decision"] if record else "unavailable"
        reason = record["reason"] if record else "proof_grade_resolver_not_available"
        receipt = harness.get(id)
        # Semantic reports of the declared injection cannot establish that it occurred.
        errors = {(err["stage"], err["file"], err["injected"])
                  for err in (receipt["errors"] if receipt else [])}
        errors.update((err["stage"], err["file"], False)
                      for err in (record["execution_errors"] if record else []) if not err["injected"])
        controls_required = case["fault"] is not None or case["first_index"] is not None
        verified = verify_controls(case, receipt) if controls_required else True
        if receipt is not None and not verified:
            errors.add(("control", None, False))
        unexpected = any(not injected for _, _, injected in errors)
        coverage = record["coverage"] if record else {}
        proof_ready = (not errors and coverage.get("indexing") == "complete"
                       and (coverage.get("import_environment") == "established"
                            or not expected["import_environment_required"])
                       and not any(item["relevant"] and item["kind"] != "informational"
                                   for item in coverage["limitations"]))
        if case["fault"] is not None:
            verified = verified and coverage.get("indexing") == "incomplete"
        justified = decision == "justified"
        target = case["truth"]["identity"]
        compatible = {identity_key(item) for item in record["compatible"]} if record else set()
        expected_compatible = ({identity_key(target)} if positive else
                               {identity_key(item) for item in expected["candidates"]})
        exact_alternatives = compatible == expected_compatible
        if kind == "member" and target is not None:
            expected_provider = next((p for p in case["truth"]["providers"] if p["file"] == target["file"]), None)
        else:
            expected_provider = None
        exact_target = (justified and record["identity"] == target
                        and (kind != "member" or record["provider"] == expected_provider))
        wrong_identity = justified and (target is not None and not exact_target
                                        or expected["reason"] in ("missing_member", "unbound_local", "unbound_name")
                                        or expected["reason"] == "unverified_external_provider"
                                        and case["truth"]["legacy"]["label"] == "external")
        lexical_exact = ("lexical" not in case or (record is not None and record["lexical"] == case["lexical"]))
        outside_boundary = justified and (not positive or not active or not proof_ready or not lexical_exact
                                          or compatible != {identity_key(record["identity"])})
        correct = active and positive and exact_target and proof_ready and exact_alternatives and lexical_exact
        ambiguous = active and expected["decision"] == "ambiguous"
        exact = ambiguous and decision == "ambiguous" and proof_ready and exact_alternatives
        assessment = expected["legacy_assessment"]
        actual_assessment = record["legacy_assessment"] if record else None
        satisfied = (decision == expected["decision"] and reason == expected["reason"]
                     and not unexpected and verified and exact_alternatives and lexical_exact
                     and (not justified or correct) and (not ambiguous or exact)
                     and (decision != "unbound" or proof_ready)
                     and (not require_legacy or assessment is None or assessment == actual_assessment))
        c = counts[kind]
        c.update({
            "labeled": 1, "expected_positive": positive,
            "active_positive": active and positive, "deferred": not active,
            "justified": justified, "correct_justified": correct,
            "incorrect_justified": justified and not correct,
            "wrong_identity": wrong_identity, "outside_proof_boundary": outside_boundary,
            "premature_justified": justified and not active,
            "must_justify_satisfied": active and positive and correct,
            "must_justify_unsatisfied": active and positive and not correct,
            "ambiguous_expected": ambiguous, "ambiguous_exact": exact,
            "unavailable": decision == "unavailable",
            "execution_failures": bool(errors), "execution_events": len(errors),
            "unexpected_execution_failures": unexpected,
            "legacy_assessments_available": actual_assessment is not None,
            "legacy_assessments_expected": active and assessment is not None,
            "legacy_assessments_exact": active and assessment is not None and assessment == actual_assessment,
            "active_unsatisfied": active and not satisfied,
        })
        if "lexical" in case:
            c["lexical_contexts"] += 1
            c["lexical_facts_exact"] += lexical_exact
            for status in ASSESSMENTS:
                c[f"assessment_{status}"] += actual_assessment == status
        if decision in reasons[kind]:
            reasons[kind][decision][reason] += 1
        normalized = None if record is None else {
            **record, **{key: sorted(record[key], key=identity_key) for key in ("discovered", "compatible")},
        }
        rows[id] = {"decision": decision, "reason": reason, "active": active,
                    "expectation_satisfied": satisfied if active else None,
                    "legacy_assessment": actual_assessment, "observation": normalized}
    metrics = {}
    for kind, c in counts.items():
        metrics[kind] = {**c, "by_reason": reasons[kind],
                         "justified_coverage": ratio(c["must_justify_satisfied"], c["active_positive"]),
                         "exact_identity_accuracy": ratio(c["correct_justified"], c["justified"]),
                         "ambiguous_candidate_accuracy": ratio(c["ambiguous_exact"], c["ambiguous_expected"])}
    lexical_cases = [case for case in supplied.values() if "lexical" in case]
    if lexical_cases:
        metrics["call"]["lexical_sites"] = len({
            identity_key([case["target"], case["query"]["span"]]) for case in lexical_cases
        })
    available = any(row["decision"] != "unavailable" for row in rows.values())
    invalid = any(c["unexpected_execution_failures"] for c in counts.values())
    local_pass = (any(c["labeled"] > c["deferred"] for c in counts.values())
                  and all(not (c["active_unsatisfied"] or c["incorrect_justified"]) for c in counts.values()))
    local = "invalid_execution" if invalid else "unavailable" if not available else "pass" if local_pass else "fail"
    acceptance = ("invalid_execution" if invalid else "partial" if not full else
                  "unavailable" if not available else "pass" if local_pass and harness.keys() == supplied.keys()
                  else "fail")
    return {"acceptance": acceptance, "local_result": local, "measurement_scope": "full" if full else "partial",
            "mission": mission, "corpus_sha256": digest,
            "missing_case_ids": sorted(canonical.keys() - supplied.keys()),
            "missing_execution_case_ids": sorted(supplied.keys() - harness.keys()),
            "domains": metrics, "cases": rows}


def _span_identity(span):
    if (not isinstance(span, dict) or set(span) != {"file", *SPAN_FIELDS}
            or any(type(span[field]) is not int for field in SPAN_FIELDS)):
        return None
    line, column, end_line, end_column = (span[field] for field in SPAN_FIELDS)
    if line < 1 or min(column, end_column) < 0 or (end_line, end_column) <= (line, column):
        return None
    try:
        file = relative_path(span["file"]).as_posix()
    except ValueError:
        return None
    return file, line, column, end_line, end_column


def _attribute_legacy_attempt(case, attempt):
    site = _span_identity(attempt.get("span"))
    if site is None:
        return "unattributable"
    if site != _span_identity(case["query"]["span"]):
        return "different"
    expected = case["lexical"]["context"]
    context = attempt.get("context")
    stack = context.get("invocations") if isinstance(context, dict) else None
    if not isinstance(stack, list) or expected["entry"] == "unknown_invocation":
        return "unattributable"
    anchors = tuple(map(_span_identity, stack))
    required = tuple(map(_span_identity, expected["frames"]))
    if None in anchors or len(anchors) != len(required):
        return "unattributable"
    return "matching" if anchors == required else "different"


def score_legacy(cases, results, *, reference="M03.2"):
    if reference not in ("M03.2", "M04"):
        raise ValueError("unknown legacy reference")
    cases = keyed(cases, "case")
    results = keyed(results, "legacy result")
    if results.keys() != cases.keys():
        raise ValueError("legacy result population does not match case IDs")
    counts = Counter(correct=0, wrong=0, undetermined=0, name_based=0, unavailable=0)
    attribution = Counter(matching=0, different=0, unattributable=0, no_applicable_observation=0)
    context_cases = {}
    for id, case in sorted(cases.items()):
        attempts = results[id]["legacy"]["attempts"]
        if reference == "M04" and "lexical" in case:
            statuses = Counter(matching=0, different=0, unattributable=0)
            applicable = []
            for attempt in attempts:
                status = _attribute_legacy_attempt(case, attempt)
                statuses[status] += 1
                if status == "matching":
                    applicable.append(attempt)
            attempts = applicable
            attribution.update(statuses)
            attribution["no_applicable_observation"] += not applicable
            context_cases[id] = {**statuses, "no_applicable_observation": not applicable}
        counts["unavailable"] += not attempts
        for attempt in attempts:
            target = attempt["selected"]
            if target is None:
                continue
            counts["name_based"] += attempt["origin"] == "candidate_backed"
            truth = case["truth"]["legacy"]
            label = ("correct" if target == truth["identity"] else "wrong") if truth["label"] == "exact" else (
                "wrong" if truth["label"] in ("external", "unbound") else "undetermined")
            counts[label] += 1
    metrics = dict(counts)
    if reference == "M04":
        metrics["context_attribution"] = {**attribution, "cases": context_cases}
    return metrics
