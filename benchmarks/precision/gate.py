"""Compare complete precision benchmark reports without executing an analyzer."""

import argparse
import json
import re
import sys
from collections import Counter
from pathlib import Path

from .manifest import corpus_digest, load_manifest, nonempty, relative_path
from .scoring import score, summarize

HERE = Path(__file__).resolve().parent
MANIFEST = HERE / "manifest.json"
REFERENCE = HERE / "baselines" / "mission-05.2-working-tree.json"

REPORT_FIELDS = {"schema_version", "metadata", "cases", "metrics", "valid"}
LABEL_FIELDS = ("id", "category", "vulnerable", "location", "unsupported_scenario")
PARTITIONS = ("matched", "duplicates", "unexpected")
CASE_FIELDS = set(LABEL_FIELDS + PARTITIONS) | {"status", "outcome", "failures", "resolution_warnings"}
FINDING_FIELDS = {"file", "line", "category", "type", "plugin", "severity", "message", "trace"}
INPUT_FIELDS = ("corpus_sha256", "ruleset", "analyzers", "python_hash_seed", "python", "dependencies")
METADATA_FIELDS = set(INPUT_FIELDS) | {"version", "commit", "engine_worktree_modified", "ruleset_sha256"}
TRANSITIONS = {
    ("TP", "TP"): "unchanged_detection",
    ("TN", "TN"): "unchanged_absence",
    ("FN", "FN"): "existing_detection_debt",
    ("FP", "FP"): "existing_precision_debt",
    ("TP", "FN"): "detection_regression",
    ("TN", "FP"): "precision_regression",
    ("FN", "TP"): "detection_improvement",
    ("FP", "TN"): "precision_improvement",
}


def _require(condition, message):
    if not condition:
        raise ValueError(message)


def _json(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _digest(value):
    return isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _validate_metadata(metadata, current_digest):
    _require(isinstance(metadata, dict), "metadata must be an object")
    missing = METADATA_FIELDS - metadata.keys()
    _require(not missing, f"metadata missing fields: {', '.join(sorted(missing))}")
    _require(metadata["ruleset"] == "factory", "ruleset mode must be factory")
    _require(metadata["corpus_sha256"] == current_digest, "corpus digest differs from the current manifest and fixtures")
    _require(_digest(metadata["ruleset_sha256"]), "ruleset_sha256 must be a SHA-256 digest")
    for key in ("version", "python", "python_hash_seed"):
        _require(nonempty(metadata[key]), f"metadata {key} must be a nonempty string")
    commit = metadata["commit"]
    _require(isinstance(commit, str) and re.fullmatch(r"[0-9a-f]{40}|[0-9a-f]{64}", commit),
             "metadata commit must be a full Git object ID")
    _require(type(metadata["engine_worktree_modified"]) is bool, "engine_worktree_modified must be a boolean")
    for key in ("analyzers", "dependencies"):
        entries = metadata[key]
        _require(isinstance(entries, dict) and entries
                 and all(nonempty(name) and nonempty(value) for name, value in entries.items()),
                 f"metadata {key} must map nonempty names to nonempty strings")
    if "engine_file_sha256" in metadata:
        hashes = metadata["engine_file_sha256"]
        _require(isinstance(hashes, dict) and hashes and all(_digest(value) for value in hashes.values()),
                 "engine_file_sha256 must map relative paths to SHA-256 digests")
        for path in hashes:
            relative_path(path)


def _validate_finding(finding):
    _require(isinstance(finding, dict) and finding.keys() == FINDING_FIELDS, "finding fields do not match schema")
    try:
        relative_path(finding["file"])
    except ValueError as error:
        raise ValueError(f"invalid finding file: {error}") from error
    _require(type(finding["line"]) is int and finding["line"] > 0, "finding line must be a positive integer")
    for key in ("category", "type", "plugin", "severity", "message"):
        _require(nonempty(finding[key]), f"finding {key} must be a nonempty string")
    _require(finding["type"].partition(" (")[0] == finding["category"], "finding category disagrees with type")
    _require(isinstance(finding["trace"], list) and all(isinstance(step, str) for step in finding["trace"]),
             "finding trace must contain only strings")


def _observations(findings):
    return Counter(_json(finding) for finding in findings)


def _validate_case(row, label):
    _require(row.keys() == CASE_FIELDS, "case fields do not match schema")
    for key in LABEL_FIELDS:
        _require(_json(row[key]) == _json(label[key]), f"{key} differs from manifest")

    findings = []
    for key in PARTITIONS:
        _require(isinstance(row[key], list), f"{key} findings must be an array")
        for finding in row[key]:
            _validate_finding(finding)
        findings.extend(row[key])

    failures = row["failures"]
    _require(isinstance(failures, list) and all(
        isinstance(failure, dict) and failure.keys() == {"kind", "message"}
        and all(nonempty(value) for value in failure.values()) for failure in failures
    ), "failures must contain kind and message strings")
    warnings = row["resolution_warnings"]
    _require(isinstance(warnings, list) and all(nonempty(value) for value in warnings),
             "resolution_warnings must contain nonempty strings")

    scored = score(label, findings, failures, warnings)
    for key in PARTITIONS:
        _require(_observations(row[key]) == _observations(scored[key]),
                 f"finding partition {key} disagrees with scorer")
    for key in ("status", "outcome"):
        _require(row[key] == scored[key], f"{key} inconsistent with findings or execution failures")
    return scored


def _validate_report(report, labels, current_digest, role):
    try:
        _require(isinstance(report, dict) and report.keys() == REPORT_FIELDS, "report fields do not match schema")
        _require(type(report["schema_version"]) is int and report["schema_version"] == 1,
                 "unsupported schema version (expected 1)")
        _validate_metadata(report["metadata"], current_digest)
        rows = report["cases"]
        _require(isinstance(rows, list), "cases must be an array")
        indexed = {}
        for row in rows:
            _require(isinstance(row, dict) and nonempty(row.get("id")), "case must be an object with a nonempty ID")
            key = row["id"]
            _require(key not in indexed, f"duplicate case ID {key}")
            indexed[key] = row
        missing = labels.keys() - indexed.keys()
        extra = indexed.keys() - labels.keys()
        _require(not missing, f"missing cases: {', '.join(sorted(missing))}; use a full benchmark run")
        _require(not extra, f"unknown cases: {', '.join(sorted(extra))}")

        scored = {}
        for key, label in labels.items():
            try:
                scored[key] = _validate_case(indexed[key], label)
            except ValueError as error:
                raise ValueError(f"{key}: {error}") from error
        summary = summarize(list(scored.values()))
        _require(_json(report["metrics"]) == _json(summary), "reported metrics differ from recomputed metrics")
        incomplete = [key for key, row in scored.items() if row["status"] != "completed"]
        _require(report["valid"] is (not incomplete), "valid flag inconsistent with case completion")
        _require(not incomplete, f"incomplete cases: {', '.join(incomplete)}; resolve execution failures and rerun")
        return scored, summary
    except ValueError as error:
        raise ValueError(f"{role} report: {error}") from error


def _compare_inputs(reference, candidate):
    for key in INPUT_FIELDS:
        _require(reference[key] == candidate[key], f"incompatible {key}: reference and candidate values differ")
    old, new = reference["ruleset_sha256"], candidate["ruleset_sha256"]
    return {
        "matching_inputs": {key: reference[key] for key in INPUT_FIELDS},
        "ruleset_sha256": {"reference": old, "candidate": new, "changed": old != new},
    }


def _compare_findings(case_id, before, after, regressions, improvements, evidence_changes):
    for key in ("unexpected", "duplicates"):
        old, new = _observations(before[key]), _observations(after[key])
        for kind, counts, events in (
            (f"new_{key}", new - old, regressions),
            (f"removed_{key}", old - new, improvements),
        ):
            for identity, count in sorted(counts.items()):
                change = {"id": case_id, "kind": kind, "finding": json.loads(identity), "count": count}
                events.append(change)
                evidence_changes.append(change)
    if before["matched"] and after["matched"]:
        old, new = before["matched"][0], after["matched"][0]
        fields = sorted(key for key in FINDING_FIELDS if old[key] != new[key])
        if fields:
            evidence_changes.append({
                "id": case_id, "kind": "matched_changed", "fields": fields,
                "reference": old, "candidate": new,
            })


def compare_reports(reference, candidate, manifest=MANIFEST):
    """Validate and compare two reports from the full current corpus."""
    cases = load_manifest(manifest)
    labels = {case["id"]: case for case in cases}
    current_digest = corpus_digest(cases, manifest)
    before, before_metrics = _validate_report(reference, labels, current_digest, "reference")
    after, after_metrics = _validate_report(candidate, labels, current_digest, "candidate")
    comparability = _compare_inputs(reference["metadata"], candidate["metadata"])

    transitions, regressions, improvements, evidence_changes = [], [], [], []
    debt = {"FP": [], "FN": []}
    for case_id in labels:
        old, new = before[case_id]["outcome"], after[case_id]["outcome"]
        kind = TRANSITIONS[old, new]
        transition = {
            "id": case_id, "category": labels[case_id]["category"], "kind": kind,
            "reference": old, "candidate": new, "transition": f"{old}->{new}",
        }
        transitions.append(transition)
        if kind.endswith("_regression"):
            regressions.append(transition)
        elif kind.endswith("_improvement"):
            improvements.append(transition)
        elif kind.endswith("_debt"):
            debt[new].append(case_id)
        _compare_findings(case_id, before[case_id], after[case_id], regressions, improvements, evidence_changes)

    return {
        "status": "fail" if regressions else "pass",
        "reference_identity": reference["metadata"],
        "candidate_identity": candidate["metadata"],
        "comparability": comparability,
        "case_transitions": transitions,
        "blocking_regressions": regressions,
        "improvements": improvements,
        "remaining_debt": debt,
        "finding_evidence_changes": evidence_changes,
        "metrics": {"reference": before_metrics, "candidate": after_metrics},
    }


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        _require(key not in result, f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def _read_report(path, role):
    try:
        report = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_unique_object)
        _json(report)  # Reject non-finite numbers, which Python's JSON decoder can accept.
        return report
    except (OSError, ValueError, RecursionError) as error:
        raise ValueError(f"cannot read {role} report {path}: {error}") from error


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--reference", type=Path, default=REFERENCE, help="Approved full reference report")
    parser.add_argument("--candidate", type=Path, required=True, help="Full candidate report")
    args = parser.parse_args(argv)
    try:
        reference = _read_report(args.reference, "reference")
        candidate = _read_report(args.candidate, "candidate")
        result = compare_reports(reference, candidate)
    except (OSError, ValueError, RecursionError) as error:
        message = str(error)
        print(f"Precision gate error: {message}", file=sys.stderr)
        print(json.dumps({"status": "invalid", "error": message}, sort_keys=True))
        return 2
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if result["status"] == "fail" else 0


if __name__ == "__main__":
    sys.exit(main())
