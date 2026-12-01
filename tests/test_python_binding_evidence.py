"""Provider/export observations made during the real Scanner lifecycle."""

import _imp
import ast
import sys
from dataclasses import FrozenInstanceError
from pathlib import Path

import pytest

from dr_source.core.scanner import Scanner
from dr_source.plugins.python.binding_evidence import ImportEnvironment, MemberEvidence, SourceSpan
from dr_source.plugins.python.plugin import PythonAstAnalyzer

FUNCTION = "def render(value):\n    return value\n"


@pytest.fixture
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    return root.resolve()


def write_project(project, sources):
    for name, text in sources.items():
        path = project / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(text if isinstance(text, bytes) else text.encode("utf-8"))


def observe(project, monkeypatch, *, kind="member", module="service", query=None, opt_in=True,
            before_analysis=None, requester="app.py", entry="fresh_top_level"):
    app = project / requester
    if query is not None or not app.exists():
        app.write_text(query or f"from {module} import render as alias\n", encoding="utf-8")
    tree = ast.parse(app.read_text(encoding="utf-8"))
    node = next(node for node in reversed(tree.body) if isinstance(node, (ast.Import, ast.ImportFrom)))
    span = SourceSpan(str(app), node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
    environment = ImportEnvironment(str(project), sys.version_info[:2], opt_in, entry)
    scanner = Scanner(str(project))
    captured = []
    analyze = PythonAstAnalyzer.analyze

    def observing(plugin, file):
        if file == str(app):
            if before_analysis:
                before_analysis()
            captured.append(plugin._import_evidence(kind, span, environment))
        return analyze(plugin, file)

    monkeypatch.setattr(PythonAstAnalyzer, "analyze", observing)
    result = scanner.scan()
    assert len(captured) == 1
    return captured[0], scanner, result, captured


def test_export_identity_alias_and_immutability(project, monkeypatch):
    write_project(project, {"service.py": "def helper():\n    pass\n\n" + FUNCTION, "peer.py": FUNCTION})
    evidence, scanner, _, _ = observe(project, monkeypatch)
    assert isinstance(evidence, MemberEvidence)
    assert evidence.decision == "justified"
    identity = evidence.identity
    assert (identity.file_path, identity.name, identity.declaration_position, identity.owner) == (
        str(project / "service.py"), "render", (4, 0), None)
    assert scanner.project_index.get_definition(identity).symbol_id == identity
    assert evidence.provider.identity.file == str(project / "service.py")
    assert evidence.provider.identity.kind == "module"
    assert evidence.provider.site.alias == "alias"
    assert evidence.provider.site.member == "render"
    assert evidence.compatible == (identity,)
    assert {Path(item.file_path).name for item in evidence.discovered} == {"peer.py", "service.py"}
    with pytest.raises(FrozenInstanceError):
        evidence.identity = None
    with pytest.raises(FrozenInstanceError):
        evidence.coverage.required_files = ()


@pytest.mark.parametrize("package_first", [False, True])
def test_ancestor_collision_is_order_independent(project, monkeypatch, package_first):
    paths = [("pkg.py", ""), ("pkg/__init__.py", ""), ("pkg/leaf.py", FUNCTION)]
    if package_first:
        paths.reverse()
    write_project(project, dict(paths))
    evidence, _, _, _ = observe(project, monkeypatch, kind="provider", module="pkg.leaf")
    assert (evidence.decision, evidence.reason, evidence.identity) == ("ambiguous", "module_collision", None)
    assert [(item.module, item.kind, Path(item.file).relative_to(project).as_posix())
            for item in evidence.compatible] == [
                ("pkg", "module", "pkg.py"), ("pkg", "package", "pkg/__init__.py")]


@pytest.mark.parametrize("failure", ["before", "after"])
def test_ancestor_failure_including_after_acknowledgment(project, monkeypatch, failure):
    write_project(project, {"pkg/__init__.py": "", "pkg/leaf.py": FUNCTION})
    original = PythonAstAnalyzer.index

    def index(plugin, path, index):
        if path == str(project / "pkg/__init__.py"):
            if failure == "after":
                original(plugin, path, index)
            raise OSError("injected ancestor failure")
        return original(plugin, path, index)

    monkeypatch.setattr(PythonAstAnalyzer, "index", index)
    evidence, _, _, _ = observe(project, monkeypatch, module="pkg.leaf")
    assert (evidence.decision, evidence.reason, evidence.coverage.indexing) == (
        "unknown", "incomplete_registration", "incomplete")
    assert str(project / "pkg/__init__.py") in evidence.coverage.required_files
    assert evidence.compatible == ()


def test_unselected_existing_provider_is_incomplete(project, monkeypatch):
    write_project(project, {"vendor/__init__.py": "", "vendor/leaf.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch, module="vendor.leaf")
    assert (evidence.reason, evidence.coverage.indexing) == ("incomplete_registration", "incomplete")
    assert tuple(item.kind for item in evidence.provider.discovered) == ("package",)


def test_missing_member_cannot_use_peer(project, monkeypatch):
    write_project(project, {"service.py": "def other():\n    pass\n", "peer.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch)
    assert (evidence.decision, evidence.reason) == ("unbound", "missing_member")
    assert evidence.provider.decision == "justified"
    assert evidence.identity is None and evidence.compatible == ()
    assert tuple(Path(item.file_path).name for item in evidence.discovered) == ("peer.py",)


@pytest.mark.parametrize("query, files", [
    ("from service import render\n", {"service/__init__.py": "", "service/render.py": ""}),
    ("from service import __doc__\n", {"service.py": FUNCTION}),
])
def test_package_submodule_and_implicit_module_attributes_decline(project, monkeypatch, query, files):
    write_project(project, files)
    evidence, _, _, _ = observe(project, monkeypatch, query=query)
    assert (evidence.provider.decision, evidence.decision, evidence.reason, evidence.compatible) == (
        "justified", "unknown", "package_or_implicit_member_unverified", ())


@pytest.mark.parametrize("source, blocker", [
    ("@decorator\n" + FUNCTION, "decorator"),
    ("def render(value=1, /):\n    pass\n", "default argument"),
    ("def render(*, value=1):\n    pass\n", "default argument"),
    ("def render(value: int):\n    pass\n", "annotation or type parameter"),
    ("def render(**value: int):\n    pass\n", "annotation or type parameter"),
    ("def render(value) -> int:\n    pass\n", "annotation or type parameter"),
    ("def __getattr__(name):\n    return None\n" + FUNCTION, "special module attribute"),
    ("async def render(value):\n    pass\n", "AsyncFunctionDef"),
    (FUNCTION + FUNCTION, "repeated declaration"),
    (FUNCTION + "other.render = render\n", "Assign"),
])
def test_initialization_declines_definition_time_effects(project, monkeypatch, source, blocker):
    write_project(project, {"service.py": source})
    evidence, _, _, _ = observe(project, monkeypatch)
    assert (evidence.decision, evidence.reason) == ("unsupported", "unsupported_provider_initialization")
    assert evidence.coverage.limitations[0].detail == blocker
    assert evidence.compatible == ()


def test_prior_request_effect_cannot_certify_pristine_provider(project, monkeypatch):
    write_project(project, {"service.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch, query=(
        "import service\nservice.render = None\nfrom service import render\n"))
    assert (evidence.decision, evidence.reason) == ("unknown", "unverified_request_prefix")


@pytest.mark.parametrize("source", [
    "def render(value, value):\n    pass\n",  # AST accepted, compiler rejects
    "return\n" + FUNCTION,  # AST accepted, compiler rejects
    b"# \xff\ndef render(value):\n    return value\n",
    "# coding: latin-1\n" + FUNCTION,
])
def test_unverifiable_provider_source_never_justifies(project, monkeypatch, source):
    write_project(project, {"service.py": source})
    evidence, _, _, _ = observe(project, monkeypatch)
    assert (evidence.decision, evidence.reason, evidence.coverage.indexing) == (
        "unknown", "unverifiable_source", "incomplete")


def test_provider_snapshot_mutation_invalidates_proof(project, monkeypatch):
    write_project(project, {"service.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch, before_analysis=lambda:
                                write_project(project, {"service.py": "\n" + FUNCTION}))
    assert (evidence.decision, evidence.reason) == ("unknown", "source_changed")


def test_declared_environment_required(project, monkeypatch):
    write_project(project, {"service.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch, opt_in=False)
    assert (evidence.decision, evidence.reason, evidence.coverage.import_environment) == (
        "unknown", "unestablished_environment", "unknown")


def test_reused_scanner_and_queries_outside_analysis_cannot_certify(project, monkeypatch):
    write_project(project, {"service.py": FUNCTION})
    evidence, scanner, _, captured = observe(project, monkeypatch)
    assert evidence.decision == "justified"
    plugin = next(item for item in scanner.extension_map[".py"] if isinstance(item, PythonAstAnalyzer))
    outside = plugin._import_evidence(
        "member", evidence.provider.site.span, ImportEnvironment(str(project), sys.version_info[:2], True))
    assert outside.coverage.indexing == "unavailable"
    with pytest.raises(ValueError, match="only provider and member"):
        plugin._import_evidence("call", evidence.provider.site.span,
                                ImportEnvironment(str(project), sys.version_info[:2], True))

    # Reusing the first index might raise duplicate registration errors. Either
    # way, a second analysis cannot certify a fresh semantic snapshot.
    scanner.scan()
    assert len(captured) == 2
    assert (captured[-1].decision, captured[-1].reason, captured[-1].coverage.indexing) == (
        "unknown", "incomplete_registration", "unavailable")


def test_builtin_provider_precedes_local_source(project, monkeypatch):
    write_project(project, {"sys.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch, module="sys")
    assert (evidence.decision, evidence.reason, evidence.identity) == (
        "unknown", "competing_interpreter_provider", None)


def test_requester_package_initializer_can_mutate_provider(project, monkeypatch):
    write_project(project, {
        "service.py": FUNCTION,
        "pkg/__init__.py": "import service\nservice.render = None\n",
        "pkg/app.py": "from service import render\n",
    })
    evidence, _, _, _ = observe(project, monkeypatch, requester="pkg/app.py", entry="package")
    assert (evidence.decision, evidence.reason, evidence.identity) == (
        "unknown", "unverified_requester_entry", None)


def test_frozen_provider_blocks_local_source(project, monkeypatch):
    module = "_frozen_importlib"
    if not _imp.is_frozen(module):
        pytest.skip("target interpreter does not provide the frozen bootstrap module")
    write_project(project, {f"{module}.py": FUNCTION, "service.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch, module=module)
    assert (evidence.decision, evidence.reason) == ("unknown", "competing_interpreter_provider")
    assert not evidence.compatible
    assert Path(evidence.provider.discovered[0].file).name == f"{module}.py"


def test_ordinary_provider_with_explicit_fresh_entry(project, monkeypatch):
    write_project(project, {"service.py": FUNCTION, "sys.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch)
    assert evidence.decision == "justified"
    assert evidence.provider.environment == ImportEnvironment(
        str(project), sys.version_info[:2], True, "fresh_top_level")
    assert Path(evidence.identity.file_path).name == "service.py"


@pytest.mark.parametrize("initializer", ["", "unsupported()\n"])
def test_nested_requester_is_outside_entry_model(project, monkeypatch, initializer):
    write_project(project, {"service.py": FUNCTION, "pkg/__init__.py": initializer,
                            "pkg/app.py": "from service import render\n"})
    # A fresh-entry declaration cannot override a nested source location.
    evidence, _, _, _ = observe(project, monkeypatch, requester="pkg/app.py")
    assert (evidence.decision, evidence.reason) == ("unknown", "unverified_requester_entry")


def test_unknown_prior_execution_cannot_certify_entry(project, monkeypatch):
    write_project(project, {"service.py": FUNCTION})
    evidence, _, _, _ = observe(project, monkeypatch, entry="unknown")
    assert (evidence.decision, evidence.reason) == ("unknown", "unverified_requester_entry")
    assert evidence.provider.environment.requester_entry == "unknown"
