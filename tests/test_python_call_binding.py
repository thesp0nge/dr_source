"""Observation-only call binding through the real Scanner."""

import pytest

from benchmarks.semantic.runner import run


@pytest.mark.parametrize("id, decision", [
    ("direct-call", "justified"), ("aliased-call", "justified"),
    ("repeated-import", "justified"), ("local-dispatch", "justified"),
    ("shadow-before", "justified"), ("import-after", "unbound"),
    ("later-local-write", "unbound"), ("global-import-after-def", "justified"),
    ("parameter-shadow", "unknown"), ("unsupported-effect", "unknown"),
    ("builtin-int", "justified"), ("local-int", "justified"),
])
def test_real_call_decisions(id, decision):
    report = run([id], reference="M04")
    row, = report["cases"]
    result = report["semantic"]["cases"][id]
    assert result["decision"] == decision
    assert result["observation"]["identity"] == row["truth"]["identity"] or decision != "justified"


@pytest.fixture
def observe(tmp_path, monkeypatch):
    import ast
    import sys

    from dr_source.core.scanner import Scanner
    from dr_source.plugins.python.binding_evidence import ImportEnvironment, SourceSpan
    from dr_source.plugins.python.call_binding import CallEnvironment, InvocationContext
    from dr_source.plugins.python.plugin import PythonAstAnalyzer

    def execute(source, query, *, peers=None, anchors=(), mutate=None, builtins=True):
        root = tmp_path.resolve() / "project"
        root.mkdir()
        sources = {"app.py": source, **(peers or {})}
        for file, text in sources.items():
            path = root / file
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(text)
        spans = {
            (file, node.lineno, node.col_offset): SourceSpan(
                str(root / file), node.lineno, node.col_offset, node.end_lineno, node.end_col_offset
            )
            for file, text in sources.items()
            for node in ast.walk(ast.parse(text)) if isinstance(node, ast.Call)
        }
        site = spans[("app.py", *query)]
        invocation = InvocationContext(
            "direct_frame" if anchors else "fresh_module",
            tuple(spans.get(("app.py", *point), SourceSpan(str(root / "app.py"), *point, *point))
                  for point in anchors),
        )
        environment = CallEnvironment(ImportEnvironment(str(root), sys.version_info[:2], True, "fresh_top_level"),
                                      builtins)
        captured = []
        original = PythonAstAnalyzer.analyze

        def analyze(plugin, file):
            if file == site.file:
                if mutate and not captured:
                    mutate(root)
                captured.append(plugin._call_binding(site, environment, invocation))
            return original(plugin, file)

        monkeypatch.setattr(PythonAstAnalyzer, "analyze", analyze)
        scanner = Scanner(str(root))
        scanner.scan()
        plugin = next(p for p in scanner.extension_map[".py"] if isinstance(p, PythonAstAnalyzer))
        return captured, scanner, plugin, (site, environment, invocation)

    return execute


def test_import_picks_export_not_name_candidate(observe):
    captured, _, _, _ = observe("import service as svc\nsvc.render()\n", (2, 0),
                                peers={"service.py": "def render(): pass\n", "other.py": "def render(): pass\n"})
    proof, = captured
    assert proof.decision == "justified"
    assert proof.target.scope.span.file.endswith("/service.py")
    assert len(proof.required_files) == 2 and proof.import_sites[0].alias == "svc"


@pytest.mark.parametrize("source, line, expected", [
    ("def f(): pass\nf(opaque())\n", 2, ("justified", None)),
    ("def f(): pass\nf(); f()\n", 2, ("unknown", "unknown_intervening_effect")),
    ("def f(): pass\nx = opaque()\nf()\n", 3, ("unknown", "unknown_intervening_effect")),
    ("def f(): pass\nf = None\nf()\n", 3, ("unknown", "unknown_callable_value")),
    ("def f(): pass\n[f := replacement for item in values]\nf()\n", 3, ("unsupported", "unsupported_execution_prefix")),
    ("def f(value=opaque()): pass\nf()\n", 2, ("unsupported", "unsupported_definition")),
    ("@decorate\ndef f(): pass\nf()\n", 3, ("unsupported", "unsupported_definition")),
    ("async def f(): pass\nf()\n", 2, ("unsupported", "unsupported_definition")),
    ("def f(): yield 1\nf()\n", 2, ("unsupported", "unsupported_definition")),
    ("def f(): pass\nglobals()['f'] = replacement\nf()\n", 3, ("unsupported", "unsupported_namespace_effect")),
    ("__builtins__ = None\nint('1')\n", 2, ("unsupported", "unsupported_namespace_effect")),
])
def test_prefix_declines_unmodeled_effects_and_looks_up_before_call_arguments(observe, source, line, expected):
    (proof,), _, _, _ = observe(source, (line, 5 if "f(); f()" in source else 0))
    assert (proof.decision, proof.reason) == expected
    assert bool(proof.target) == (expected[0] == "justified")


@pytest.mark.parametrize("module, is_frozen", [("sys", False), ("_frozen_importlib", True)])
def test_interpreter_provider_conflict(observe, module, is_frozen):
    import _imp

    if is_frozen and not _imp.is_frozen(module):
        pytest.skip("interpreter has no frozen bootstrap provider")
    (proof,), _, _, _ = observe(f"from {module} import render\nrender()\n", (2, 0),
                               peers={f"{module}.py": "def render(): pass\n"})
    assert (proof.decision, proof.reason) == ("unknown", "competing_interpreter_provider")


def test_package_initialization_is_not_bypassed(observe):
    (proof,), _, _, _ = observe("from pkg.service import render\nrender()\n", (2, 0),
                               peers={"pkg/__init__.py": "opaque()\n", "pkg/service.py": "def render(): pass\n"})
    assert (proof.decision, proof.reason) == ("unsupported", "unsupported_package_initialization")


def test_opaque_prefix_prevents_following_import_proof(observe):
    (proof,), _, _, _ = observe("opaque()\nfrom service import render\nrender()\n", (3, 0),
                               peers={"service.py": "def render(): pass\n"})
    assert (proof.decision, proof.reason) == ("unknown", "unknown_intervening_effect")
    assert not proof.import_sites


def test_missing_provider_registration_is_explicit(observe, monkeypatch):
    from pathlib import Path

    from dr_source.plugins.python.plugin import PythonAstAnalyzer

    original = PythonAstAnalyzer.index

    def index(plugin, file, project):
        if Path(file).name == "service.py":
            raise OSError("injected provider omission")
        return original(plugin, file, project)

    monkeypatch.setattr(PythonAstAnalyzer, "index", index)
    (proof,), _, _, _ = observe("from service import render\nrender()\n", (2, 0),
                               peers={"service.py": "def render(): pass\n"})
    assert proof.reason == "incomplete_registration" and not proof.indexing_complete
    assert any(file.endswith("/service.py") for file in proof.required_files)


def test_changed_provider_cannot_be_used(observe):
    def mutate(root):
        (root / "service.py").write_text("def render(): pass\n# byte change\n")

    (proof,), _, _, _ = observe("from service import render\nrender()\n", (2, 0), mutate=mutate,
                               peers={"service.py": "def render(): pass\n"})
    assert proof.reason == "source_changed" and not proof.indexing_complete


@pytest.mark.parametrize("source, query, anchors, expected", [
    ("def wrapper():\n    y: (hidden := 1)\n    hidden()\nwrapper()\n", (3, 4), ((4, 0),), ("unbound", "unbound_local")),
    ("def wrapper():\n    y: object\n    y()\nwrapper()\n", (3, 4), ((4, 0),), ("unbound", "unbound_local")),
    ("def wrapper(parameter):\n    parameter()\nwrapper(None)\n", (2, 4), ((3, 0),), ("unknown", "unknown_parameter")),
    ("def wrapper():\n    f()\nwrapper()\n", (2, 4), ((3, 1),), ("unknown", "unknown_invocation")),
    ("def wrapper():\n    f()\ndef other(): pass\nwrapper = other\nwrapper()\n",
     (2, 4), ((5, 0),), ("unknown", "unknown_invocation")),
    ("def outer():\n    def inner():\n        f()\n    inner()\nouter()\n",
     (3, 8), ((4, 4), (5, 0)), ("unsupported", "unsupported_callable_expression")),
    ("def outer(f):\n    def inner():\n        f()\n    return inner\n",
     (3, 8), (), ("unknown", "unknown_invocation")),
])
def test_frame_anchors_and_unbound_slots(observe, source, query, anchors, expected):
    (proof,), _, _, _ = observe(source, query, anchors=anchors)
    assert (proof.decision, proof.reason) == expected


def test_builtin_environment_requires_explicit_premise(observe):
    (proof,), _, _, _ = observe("int('1')\n", (1, 0), builtins=False)
    assert (proof.decision, proof.reason) == ("unknown", "unestablished_environment")


def test_generic_environment_is_unavailable_for_call_proof(observe):
    import ast

    if not hasattr(ast, "TypeAlias"):
        pytest.skip("generic syntax requires Python 3.12")
    (proof,), _, _, _ = observe("class C[T]:\n    def method(self):\n        T()\n", (3, 8))
    assert (proof.decision, proof.reason) == ("unknown", "unsupported_type_parameter_scope")


def test_sealed_lifecycle_and_reuse(observe):
    captured, scanner, plugin, query = observe("def f(): pass\nf()\n", (2, 0))
    assert captured[0].decision == "justified"
    assert plugin._call_binding(*query).reason == "incomplete_registration"
    scanner.scan()
    assert captured[-1].reason == "incomplete_registration"


def test_prefix_budget_is_deterministic(observe, monkeypatch):
    from dr_source.plugins.python import call_binding

    monkeypatch.setattr(call_binding, "_MAX_STEPS", 2)
    (proof,), _, _, _ = observe("def f(): pass\npass\nf()\n", (3, 0))
    assert (proof.decision, proof.reason, proof.detail) == (
        "unknown", "resource_exhaustion", "prefix operation limit")


def test_distinct_invocations_remain_distinct_without_parameter_transfer():
    report = run(["invocation-first", "invocation-second"], reference="M04")
    contexts = set()
    for r in report["cases"]:
        evidence = r["production_evidence"]
        assert evidence["observation"]["reason"] == "unknown_parameter"
        assert evidence["verified_frames"] == []
        contexts.add(evidence["observation"]["lexical"]["context"]["frames"][0]["line"])
    assert contexts == {6, 7}


def test_m04_blocker_is_missing_legacy_invocation_claims_not_missing_semantic_proofs():
    report = run([], reference="M04")
    assert report["execution_counts"] == {"completed": 66, "error": 0, "expected_index_failure": 2}
    assert report["semantic"]["acceptance"] == "fail"
    calls = [r for r in report["cases"] if r["query"]["kind"] == "call"]
    assert len(calls) == 44
    for r in calls:
        evidence = r["production_evidence"]
        decision = evidence["observation"]
        assert decision["decision"] == r["expectation"]["decision"]
        assert decision["reason"] == r["expectation"]["reason"]
        if decision["decision"] == "justified":
            assert decision["identity"] == r["truth"]["identity"]
        if not report["semantic"]["cases"][r["id"]]["expectation_satisfied"]:
            assert evidence["legacy_assessment_provenance"]["basis"] == "no_applicable_invocation_claim"
            assert decision["legacy_assessment"] is None
    metrics = report["semantic"]["domains"]["call"]
    assert (metrics["correct_justified"], metrics["incorrect_justified"], metrics["outside_proof_boundary"],
            metrics["active_unsatisfied"]) == (16, 0, 0, 12)


@pytest.mark.parametrize("before, after, generator", [
    ("    x: (yield 1)\n", "", True),
    ("    x: (yield from ())\n", "", True),
    ("    yield 1\n", "", True),
    ("", "    def nested():\n        yield 1\n", False),
    ("    x: (lambda: (yield 1))\n", "", False),
    ("    x: object\n", "", False),
])
def test_compiler_generator_flags_constrain_frames(observe, before, after, generator):
    import inspect
    from types import CodeType

    prefix = "def f():\n" + before
    call_line = len(prefix.splitlines()) + 1
    source = prefix + "    int(1)\n" + after + "f()\n"
    expected = "unsupported" if generator else "justified"
    module = compile(source, "probe.py", "exec", dont_inherit=True)
    (code,) = (item for item in module.co_consts if isinstance(item, CodeType) and item.co_name == "f")
    assert bool(code.co_flags & inspect.CO_GENERATOR) is generator
    (proof,), _, _, _ = observe(source, (call_line, 4), anchors=((len(source.splitlines()), 0),))
    assert proof.decision == expected
    assert len(proof.verified_frames) == (0 if generator else 1)
    if generator:
        assert proof.reason == "unsupported_definition"
        assert proof.target is None
    else:
        assert proof.target.name == "int"


@pytest.mark.parametrize("source, site, anchors, expected, reason", [
    ("def f():\n    pass\n\nx = __definitely_missing__\nf()\n", (5, 0), (),
     "unknown", "unsupported_execution_prefix"),
    ("def f(): pass\nx = absent\nf()\n", (3, 0), (), "unknown", "unsupported_execution_prefix"),
    ("def f():\n    x = __definitely_missing__\n    int(1)\nf()\n", (3, 4), ((4, 0),),
     "unknown", "unsupported_execution_prefix"),
    ("def f(): pass\nx = __loader__\nf()\n", (3, 0), (), "unknown", "unsupported_execution_prefix"),
    ("def f(): pass\nx = f\nx()\n", (3, 0), (), "justified", None),
    ("x = int\nx(1)\n", (2, 0), (), "justified", None),
    ("def f(): pass\nx = len\nf()\n", (3, 0), (), "justified", None),
    ("x = len\nx([])\n", (2, 0), (), "unknown", "unknown_callable_value"),
    ("def f(): pass\nf(__definitely_missing__)\n", (2, 0), (), "justified", None),
])
def test_assignment_prefix_requires_established_read_availability(observe, source, site, anchors, expected, reason):
    (proof,), _, _, _ = observe(source, site, anchors=anchors)
    assert (proof.decision, proof.reason) == (expected, reason)
    assert (proof.target is not None) == (expected == "justified")
