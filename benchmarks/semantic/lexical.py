"""Load the independent M04 extension without rewriting the approved base."""

import ast
import hashlib
import json
import re
from pathlib import PurePosixPath

from benchmarks.precision.manifest import corpus_digest, project_files

from .manifest import MANIFEST, fields, identity_key, load_manifest, nonempty, unique_object, validate_case, validate_span

LEXICAL_MANIFEST = MANIFEST.with_name("lexical-manifest.json")
ENTRIES = ("fresh_module", "direct_frame", "unknown_invocation", "abstract_module")
LOOKUPS = ("module", "local", "enclosing", "class", "builtin", "global")


def scope_at(tree, query_node):
    # This validates a structural AST anchor only. It does not infer a name's
    # lexical classification or decide whether any invocation is possible.
    for block in (node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.ClassDef))):
        if any(query_node is item for statement in block.body for item in ast.walk(statement)):
            yield block


def validate_lexical(case):
    info = case["lexical"]
    fields(info, "scope", "lookup", "context")
    if info["lookup"] not in LOOKUPS:
        raise ValueError("invalid lexical lookup")
    context = info["context"]
    fields(context, "entry", "frames", "premise")
    if (context["entry"] not in ENTRIES or not isinstance(context["frames"], list)
            or (context["entry"] == "direct_frame") != bool(context["frames"])
            or (context["premise"] is not None and not nonempty(context["premise"]))):
        raise ValueError("invalid invocation context")
    target = MANIFEST.parent / case["target"]
    trees = {path.relative_to(target).as_posix(): ast.parse(path.read_bytes())
             for path in project_files(target)}
    query = case["query"]["span"]
    node = validate_span(query, trees, ast.Call)
    scope = info["scope"]
    fields(scope, "kind", "line", "column")
    blocks = list(scope_at(trees[query["file"]], node))
    # Nested declarations start later than their enclosing declarations.
    block = max(blocks, key=lambda item: (item.lineno, item.col_offset), default=None)
    anchor = (("class" if isinstance(block, ast.ClassDef) else "function", block.lineno, block.col_offset)
              if block else ("module", 1, 0))
    if (type(scope["line"]) is not int or type(scope["column"]) is not int
            or (scope["kind"], scope["line"], scope["column"]) != anchor):
        raise ValueError("lexical scope does not match the structural source anchor")
    for frame in context["frames"]:
        validate_span(frame, trees, ast.Call)


def load_lexical(base=None):
    base = load_manifest(MANIFEST) if base is None else base
    by_id = {case["id"]: case for case in base}
    data = json.loads(LEXICAL_MANIFEST.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    fields(data, "schema_version", "reviews", "cases")
    if type(data["schema_version"]) is not int or data["schema_version"] != 1:
        raise ValueError("unsupported lexical manifest schema")
    if not isinstance(data["reviews"], list) or not isinstance(data["cases"], list):
        raise ValueError("lexical manifest needs reviews and cases")
    deferred = {case["id"] for case in base if case["query"]["kind"] == "call"}
    reviewed = set()
    for review in data["reviews"]:
        fields(review, "id", "lexical", "review", "clarification")
        id = review["id"]
        if id not in deferred or id in reviewed or not nonempty(review["review"]):
            raise ValueError(f"invalid deferred review {id!r}")
        reviewed.add(id)
        clarification = review["clarification"]
        if clarification not in ({}, {"legacy_assessment": "binding_basis_invalidated", "legacy_label": "unknown"}):
            raise ValueError(f"invalid legacy clarification {id}")
        case = by_id[id]
        if clarification:
            # This changes the evidence classification for M04 only.
            if case["truth"]["legacy"] != {"label": "external", "identity": None}:
                raise ValueError(f"clarification cannot rewrite runtime identity {id}")
            case = {**case,
                    "truth": {**case["truth"], "legacy": {"label": clarification["legacy_label"], "identity": None}},
                    "expectation": {**case["expectation"], "legacy_assessment": clarification["legacy_assessment"]}}
        by_id[id] = {**case, "lexical": review["lexical"]}
    if reviewed != deferred:
        raise ValueError("all original deferred call controls require a review")

    targets = {PurePosixPath(case["target"]) for case in base}
    for case in data["cases"]:
        id = case.get("id") if isinstance(case, dict) else None
        if not isinstance(id, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", id) or id in by_id:
            raise ValueError("invalid or duplicate lexical case ID")
        if case["query"]["kind"] != "call" or "lexical" not in case:
            raise ValueError(f"{id}: expected a lexical call case")
        target = PurePosixPath(case["target"])
        validate_case(MANIFEST.parent, {key: value for key, value in case.items() if key != "lexical"},
                      targets - {target})
        targets.add(target)
        by_id[id] = case
    seen = set()
    for case in by_id.values():
        if "lexical" in case:
            validate_lexical(case)
            key = identity_key([case["target"], case["query"]["span"], case["lexical"]["context"]])
            if key in seen:
                raise ValueError("duplicate lexical query and context")
            seen.add(key)
    return sorted(by_id.values(), key=lambda case: case["id"])


def lexical_digest(population):
    """Cover both manifests, all referenced sources, and the extension format."""
    return hashlib.sha256(
        f"M04\0{corpus_digest(load_manifest(MANIFEST), MANIFEST)}\0{corpus_digest(population, LEXICAL_MANIFEST)}".encode()
    ).hexdigest()
