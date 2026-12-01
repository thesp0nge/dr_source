"""Load independent semantic labels and validate their source identities."""

import ast
import json
import re
from pathlib import Path

from benchmarks.precision.manifest import nonempty, project_files, relative_path

KINDS = ("provider", "member", "call")
MISSIONS = {"M03.2": 0, "M04": 1}
DECISIONS = ("justified", "ambiguous", "unsupported", "unknown", "unbound")
ASSESSMENTS = ("confirmed", "target_contradicted", "binding_basis_invalidated",
               "undetermined", "not_applicable")
MANIFEST = Path(__file__).with_name("manifest.json")
REASONS = {
    "justified": (None,),
    "ambiguous": ("module_collision",),
    "unbound": ("missing_member", "unbound_name", "unbound_local"),
    "unsupported": ("unsupported_provider_initialization", "unsupported_package_initialization",
                    "unsupported_namespace_layout", "unsupported_control_flow",
                    "unsupported_namespace_effect", "unsupported_class_execution"),
    "unknown": ("incomplete_registration", "unverified_external_provider",
                "missing_relative_import_anchor", "unknown_intervening_effect", "unknown_parameter",
                "unknown_enclosing_value", "unknown_invocation"),
}
SPAN_FIELDS = ("line", "column", "end_line", "end_column")
STAGES = ("before-registration", "after-partial-registration")


def fields(value, *keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        raise ValueError(f"expected fields {', '.join(keys)}")


def module_name(value):
    if not nonempty(value) or not all(part.isidentifier() for part in value.lstrip(".").split(".")):
        raise ValueError("invalid module name")


def span_for(file, node):
    return dict(file=file, line=node.lineno, column=node.col_offset,
                end_line=node.end_lineno, end_column=node.end_col_offset)


def validate_span(span, trees, forms):
    fields(span, "file", *SPAN_FIELDS)
    file = str(relative_path(span["file"]))
    if file not in trees or any(type(span[key]) is not int for key in SPAN_FIELDS):
        raise ValueError("invalid source span")
    for node in ast.walk(trees[file]):
        if isinstance(node, forms) and span_for(file, node) == span:
            return node
    raise ValueError("source span must exactly identify the expected AST operation")


def identity_key(identity):
    return json.dumps(identity, sort_keys=True)


def validate_identity(identity, kind, trees=None):
    if kind == "call" and isinstance(identity, dict) and identity.get("kind") == "builtin":
        fields(identity, "kind", "module", "name")
        if identity["module"] != "builtins" or not nonempty(identity["name"]) or not identity["name"].isidentifier():
            raise ValueError("invalid builtin callable identity")
        return
    if kind == "provider":
        fields(identity, "file", "module", "kind")
        module_name(identity["module"])
        file = relative_path(identity["file"])
        parts = tuple(identity["module"].split("."))
        is_package = identity["kind"] == "package"
        expected = (*parts, "__init__.py") if is_package else (*parts[:-1], parts[-1] + ".py")
        if identity["kind"] not in ("module", "package") or file.parts != expected:
            raise ValueError("provider path must match its module and kind")
    else:
        fields(identity, "file", "line", "column", "name", "kind", "owner")
        file = relative_path(identity["file"])
        if (not nonempty(identity["name"]) or not identity["name"].isidentifier()
                or type(identity["line"]) is not int or identity["line"] < 1
                or type(identity["column"]) is not int or identity["column"] < 0
                or identity["kind"] not in ("function", "class", "method")
                or (identity["owner"] is not None and not nonempty(identity["owner"]))
                or (identity["kind"] == "method" and identity["owner"] is None)):
            raise ValueError("invalid declaration identity")
    if trees is None:
        return
    if str(file) not in trees:
        raise ValueError("identity references a nonexistent source file")
    if kind != "provider":
        def declarations(node, owners=()):
            for child in ast.iter_child_nodes(node):
                child_owners = owners
                if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                    category = ("class" if isinstance(child, ast.ClassDef) else
                                "method" if isinstance(node, ast.ClassDef) else "function")
                    yield (child.lineno, child.col_offset, child.name, category,
                           ".".join(owners) or None)
                    child_owners = (*owners, child.name)
                yield from declarations(child, child_owners)

        expected = tuple(identity[key] for key in ("line", "column", "name", "kind", "owner"))
        if expected not in declarations(trees[str(file)]):
            raise ValueError("identity references a nonexistent declaration")


def validate_case(root, case, prior_targets):
    fields(case, "id", "language", "target", "assumptions", "query", "truth", "expectation",
           "fault", "first_index", "legacy_span", "rationale", "characteristics")
    if case["language"] != "python" or not nonempty(case["rationale"]):
        raise ValueError("expected Python case with rationale")
    tags = case["characteristics"]
    if not isinstance(tags, list) or not tags or not all(map(nonempty, tags)) or len(set(tags)) != len(tags):
        raise ValueError("invalid characteristics")
    relative = relative_path(case["target"])
    target = root / relative
    if (len(relative.parts) < 3 or relative.parts[:2] != ("fixtures", "python")
            or not target.is_dir() or target.resolve() != root.resolve() / relative):
        raise ValueError("target must be under fixtures/python without symlinks")
    if any(relative == other or relative in other.parents or other in relative.parents
           for other in prior_targets):
        raise ValueError("fixture projects must be disjoint")
    prior_targets.add(relative)
    trees = {path.relative_to(target).as_posix(): ast.parse(path.read_bytes(), filename=str(path))
             for path in project_files(target)}

    assumptions = case["assumptions"]
    fields(assumptions, "import_root", "python", "environment", "effects", "invocation")
    if assumptions["import_root"] != "." or not all(map(nonempty, assumptions.values())):
        raise ValueError("expected fixture import root and explicit semantic assumptions")
    query = case["query"]
    if not isinstance(query, dict) or query.get("kind") not in KINDS:
        raise ValueError("unknown query kind")
    kind = query["kind"]
    if kind == "call":
        fields(query, "kind", "span")
        validate_span(query["span"], trees, ast.Call)
    else:
        fields(query, "kind", "module", "member", "span")
        module_name(query["module"])
        member = query["member"]
        forms = (ast.Import, ast.ImportFrom) if kind == "provider" else ast.ImportFrom
        node = validate_span(query["span"], trees, forms)
        # A span suffices for these fixtures because each import has one alias.
        if (len(node.names) != 1 or (kind == "provider" and member is not None)
                or (kind == "member" and (not nonempty(member) or not member.isidentifier()))):
            raise ValueError("expected a single import operation with a member only for member queries")
        actual_module = ("." * node.level + (node.module or "")
                         if isinstance(node, ast.ImportFrom) else node.names[0].name)
        if actual_module != query["module"] or (kind == "member" and member != node.names[0].name):
            raise ValueError("query does not match its import")
    if case["legacy_span"] is not None:
        validate_span(case["legacy_span"], trees, ast.Call)
    if kind == "call" and query["span"] != case["legacy_span"]:
        raise ValueError("call query and legacy span must agree")

    truth = case["truth"]
    expectation = case["expectation"]
    fields(truth, "providers", "runtime", "identity", "legacy")
    fields(expectation, "mission", "decision", "reason", "candidates", "legacy_assessment", "import_environment_required")
    if not nonempty(truth["runtime"]):
        raise ValueError("runtime rationale is required")
    decision = expectation["decision"]
    mission = "M04" if kind == "call" else "M03.2"
    if (decision not in DECISIONS or expectation["mission"] != mission
            or expectation["reason"] not in REASONS[decision]
            or type(expectation["import_environment_required"]) is not bool
            or kind != "call" and not expectation["import_environment_required"]
            or expectation["legacy_assessment"] not in (*ASSESSMENTS, None)
            or kind != "call" and expectation["legacy_assessment"] is not None):
        raise ValueError("invalid capability or legacy assessment")
    validate_candidates(truth["providers"], "provider", trees)
    if kind != "call" and any(p["module"] != query["module"] for p in truth["providers"]):
        raise ValueError("provider alternatives must match the requested module")
    identity = truth["identity"]
    if identity is not None:
        validate_identity(identity, kind, trees)
        if kind == "provider" and identity not in truth["providers"]:
            raise ValueError("provider identity absent from alternatives")
        if kind == "member" and identity["name"] != member:
            raise ValueError("declaration does not match requested member")
    legacy = truth["legacy"]
    fields(legacy, "label", "identity")
    if (legacy["label"] not in ("exact", "external", "unbound", "unknown")
            or (legacy["label"] == "exact") != (legacy["identity"] is not None)
            or case["legacy_span"] is None and legacy["label"] != "unknown"
            or kind == "call" and identity != legacy["identity"]):
        raise ValueError("contradictory legacy label")
    if legacy["identity"] is not None:
        validate_identity(legacy["identity"], "call", trees)
    candidates = expectation["candidates"]
    validate_candidates(candidates, kind, trees)
    if ((decision == "justified" and identity is None)
            or (decision == "unbound" and identity is not None)
            or (decision == "ambiguous" and len(candidates) < 2)
            or (decision != "ambiguous" and candidates)
            or (kind == "provider" and any(p not in truth["providers"] for p in candidates))
            or (decision == "justified" and kind == "member"
                and identity["file"] not in {p["file"] for p in truth["providers"]})):
        raise ValueError("contradictory semantic expectation")

    fault = case["fault"]
    if fault is not None:
        fields(fault, "file", "stage")
        if (fault["stage"] not in STAGES or fault["file"] not in {p["file"] for p in truth["providers"]}
                or decision != "unknown" or expectation["reason"] != "incomplete_registration" or kind == "call"):
            raise ValueError("invalid indexing fault control")
    first = case["first_index"]
    if first is not None and (kind != "provider" or decision != "ambiguous"
                              or first not in {p["file"] for p in candidates} or fault is not None):
        raise ValueError("invalid forced indexing order")


def validate_candidates(values, kind, trees=None):
    if not isinstance(values, list):
        raise ValueError("candidates must be a list")
    for identity in values:
        validate_identity(identity, kind, trees)
    if len({identity_key(identity) for identity in values}) != len(values):
        raise ValueError("duplicate candidate identity")


def unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError(f"duplicate JSON field {key}")
        result[key] = value
    return result


def load_manifest(path):
    path = Path(path)
    data = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=unique_object)
    fields(data, "schema_version", "cases")
    if type(data["schema_version"]) is not int or data["schema_version"] != 2:
        raise ValueError("unsupported manifest schema")
    if not isinstance(data["cases"], list) or not data["cases"]:
        raise ValueError("expected nonempty cases list")
    seen = set()
    targets = set()
    for case in data["cases"]:
        id = case.get("id") if isinstance(case, dict) else None
        if not isinstance(id, str) or not re.fullmatch(r"[a-z0-9]+(?:-[a-z0-9]+)*", id) or id in seen:
            raise ValueError(f"invalid or duplicate case ID {id!r}")
        seen.add(id)
        try:
            validate_case(path.parent, case, targets)
        except (ValueError, SyntaxError, TypeError) as error:
            raise ValueError(f"{id}: {error}") from error
    return sorted(data["cases"], key=lambda case: case["id"])
