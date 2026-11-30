"""Validate manifest labels and restrict the scan inputs to fixture projects."""

import hashlib
import json
import re
from pathlib import Path, PurePosixPath

CATEGORIES = {"SQL_INJECTION": "CWE-89", "COMMAND_INJECTION": "CWE-78"}
FIELDS = {
    "id", "language", "target", "cwe", "category", "vulnerable", "location",
    "rationale", "assumptions", "characteristics", "unsupported_scenario",
}


def nonempty(value):
    return isinstance(value, str) and bool(value.strip())


def relative_path(value):
    if not nonempty(value) or "\\" in value:
        raise ValueError("expected a POSIX relative path")
    path = PurePosixPath(value)
    if path.is_absolute() or ".." in path.parts or path.as_posix() != value or value == ".":
        raise ValueError(f"invalid relative path {value!r}")
    return path


def project_files(target):
    files = []
    for entry in sorted(target.rglob("*")):
        if entry.is_symlink():
            raise ValueError(f"symlink in fixture project: {entry.name}")
        if entry.is_dir():
            continue
        if not entry.is_file() or entry.suffix != ".py":
            raise ValueError(f"fixture projects may contain only Python files: {entry.name}")
        files.append(entry)
    if not files:
        raise ValueError("fixture project is empty")
    return files


def corpus_digest(cases, manifest):
    digest = hashlib.sha256()
    paths = {manifest}
    for case in cases:
        paths.update(project_files(manifest.parent / case["target"]))
    for path in sorted(paths):
        identity = path.relative_to(manifest.parent).as_posix().encode("utf-8")
        digest.update(identity + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def load_manifest(path):
    data = json.loads(path.read_text(encoding="utf-8"))
    if (not isinstance(data, dict) or set(data) != {"schema_version", "cases"}
            or type(data["schema_version"]) is not int or data["schema_version"] != 1
            or not isinstance(data["cases"], list) or not data["cases"]):
        raise ValueError("expected schema version 1 and a nonempty cases list")

    seen_ids = set()
    seen_targets = set()
    for case in data["cases"]:
        if not isinstance(case, dict) or set(case) != FIELDS:
            raise ValueError("case fields do not match schema version 1")
        case_id = case["id"]
        if not isinstance(case_id, str) or not re.fullmatch("[a-z0-9]+(?:-[a-z0-9]+)*", case_id):
            raise ValueError(f"invalid case ID {case_id!r}")
        if case_id in seen_ids:
            raise ValueError(f"duplicate case ID {case_id}")
        try:
            validate_case(path.parent, case, seen_targets)
        except ValueError as error:
            raise ValueError(f"{case_id}: {error}") from error
        seen_ids.add(case_id)
        seen_targets.add(Path(case["target"]))
    return sorted(data["cases"], key=lambda case: case["id"])


def validate_case(root, case, seen_targets):
    if case["language"] != "python" or not isinstance(case["category"], str):
        raise ValueError("expected a Python case and string category")
    if case["category"] not in CATEGORIES or CATEGORIES[case["category"]] != case["cwe"]:
        raise ValueError("unknown category/CWE mapping")
    if type(case["vulnerable"]) is not bool:
        raise ValueError("vulnerable must be a boolean")
    if not all(nonempty(case[field]) for field in ("rationale", "assumptions")):
        raise ValueError("rationale and assumptions are required")
    tags = case["characteristics"]
    if not isinstance(tags, list) or not tags or not all(map(nonempty, tags)) or len(set(tags)) != len(tags):
        raise ValueError("characteristics must contain unique nonempty strings")
    if case["unsupported_scenario"] is not None and not nonempty(case["unsupported_scenario"]):
        raise ValueError("unsupported_scenario must be null or a nonempty string")

    relative = relative_path(case["target"])
    if relative.parts[:2] != ("fixtures", "python") or len(relative.parts) < 3:
        raise ValueError("target must be a case project under fixtures/python")
    target = root.joinpath(relative)
    if not target.is_dir() or target.resolve() != root.resolve().joinpath(relative):
        raise ValueError("target must be a real directory without symlink components")
    if any(relative == prior or relative in prior.parents or prior in relative.parents for prior in seen_targets):
        raise ValueError("fixture projects must be disjoint")

    location = case["location"]
    if not isinstance(location, dict) or set(location) != {"file", "line"}:
        raise ValueError("location must specify a file and line")
    operation = target.joinpath(relative_path(location["file"]))
    if operation not in project_files(target):
        raise ValueError("location must reference a project Python file")
    line = location["line"]
    lines = operation.read_text(encoding="utf-8").splitlines()
    if type(line) is not int or not 1 <= line <= len(lines) or not lines[line - 1].strip():
        raise ValueError("location must reference a nonblank line")
