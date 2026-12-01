"""Structural lexical observations through the real Scanner."""

import pytest

from benchmarks.semantic.runner import run


@pytest.mark.parametrize("id, lookup", [
    ("later-local-write", "local"),
    ("parameter-shadow", "local"),
    ("global-rebind-before-invoke", "global"),
    ("nonlocal-unknown", "enclosing"),
    ("method-skips-class", "global"),
    ("nested-enclosing", "enclosing"),
    ("same-line-calls", "module"),
    ("repeated-local", "module"),
])
def test_production_lexical_controls(id, lookup):
    report = run([id], reference="M04")
    row, = report["cases"]
    record = report["semantic"]["cases"][id]
    assert record["decision"] == "unavailable"
    assert record["observation"] is not None, "production lexical facts unavailable"
    assert record["observation"]["lexical"]["lookup"] == lookup
    assert record["observation"]["lexical"]["scope"] == row["lexical"]["scope"]


@pytest.fixture
def scan_facts(tmp_path, monkeypatch):
    import ast

    from dr_source.core.scanner import Scanner
    from dr_source.plugins.python.binding_evidence import SourceSpan
    from dr_source.plugins.python.plugin import PythonAstAnalyzer

    def execute(source, before=None):
        path = (tmp_path / "app.py").resolve()
        raw = source.encode() if isinstance(source, str) else source
        path.write_bytes(raw)
        tree = ast.parse(raw.decode(errors="ignore"))
        spans = {
            (node.lineno, node.col_offset): SourceSpan(
                str(path), node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
            for node in ast.walk(tree) if isinstance(node, ast.Call)
        }
        observed = {}
        original = PythonAstAnalyzer.analyze

        def analyze(plugin, filename):
            if filename == str(path):
                if before:
                    before(path)
                observed.update({key: plugin._lexical_facts(span) for key, span in spans.items()})
                if spans:
                    span = next(iter(spans.values()))
                    invalid = type(span)(span.file, span.line, span.column, span.end_line, span.end_column + 1)
                    observed["wrong_span"] = plugin._lexical_facts(invalid)
            return original(plugin, filename)

        monkeypatch.setattr(PythonAstAnalyzer, "analyze", analyze)
        scanner = Scanner(str(path))
        scanner.scan()
        plugin = next(p for p in scanner.extension_map[".py"] if isinstance(p, PythonAstAnalyzer))
        return observed, spans, scanner, plugin

    return execute


@pytest.mark.parametrize("statement, kind", [
    ("name = other", "alias_assignment"),
    ("name = 1", "assignment"),
    ("import package as name", "import"),
    ("def name(): pass", "function_declaration"),
    ("class name: pass", "class_declaration"),
    ("name, other = pair", "assignment_destructure"),
    ("name += 1", "augmented_write"),
    ("del name", "delete"),
    ("name: object", "bare_annotation"),
    ("name: object = other", "annotated_write"),
    ("for name in seq: pass", "loop_target"),
    ("with context as name: pass", "with_target"),
    ("(name := other)", "named_expression_write"),
    ("try: pass\n    except Exception as name: pass", "exception_target"),
])
def test_whole_block_facts_match_compiler(scan_facts, statement, kind):
    import symtable

    source = f"def outer():\n    name()\n    {statement}\n"
    oracle, = symtable.symtable(source, "probe.py", "exec").get_children()
    assert oracle.lookup("name").is_local()
    observed, _, _, _ = scan_facts(source)
    evidence = observed[2, 4]
    assert evidence.route == "local"
    writes = [op for op in evidence.scope.operations if op.name == "name" and op.kind == kind]
    assert len(writes) == 1
    assert writes[0].binding_scope == evidence.scope.identity
    if kind == "bare_annotation":
        assert writes[0].value is None


def test_parameters_and_receiver_writes(scan_facts):
    source = ("def test(a, /, b, *args, c, **kwargs):\n"
              "    a()\n    receiver.attr = 0\n    receiver[0] = 0\n    receiver()\n")
    facts, _, _, _ = scan_facts(source)
    evidence = facts[2, 4]
    assert evidence.route == "local"
    assert evidence.scope.parameters == frozenset({"a", "b", "args", "c", "kwargs"})
    assert facts[5, 4].route == "global"
    assert "receiver" not in evidence.scope.names
    assert [op.kind for op in evidence.scope.operations].count("namespace_or_attribute_write") == 2


def test_class_scope_and_capture_routes_match_compiler(scan_facts):
    import symtable

    source = (
        "def outer():\n    def name(): pass\n    class C:\n        def name(): pass\n"
        "        name()\n        def method(self):\n            name()\n"
        "        def redirect(self):\n            nonlocal name\n            name = value\n            name()\n"
        "        def external(self):\n            global name\n            name = value\n            name()\n"
    )
    facts, _, _, _ = scan_facts(source)
    outer, = symtable.symtable(source, "probe.py", "exec").get_children()
    cls = next(child for child in outer.get_children() if child.get_name() == "C")
    assert cls.lookup("name").is_local()
    assert next(child for child in cls.get_children() if child.get_name() == "method").lookup("name").is_free()
    assert next(child for child in cls.get_children() if child.get_name() == "redirect").lookup("name").is_nonlocal()
    assert next(child for child in cls.get_children() if child.get_name() == "external").lookup("name").is_declared_global()
    assert facts[5, 8].route == "class"
    method = facts[7, 12]
    assert method.route == "enclosing"
    assert method.scope.parent.kind == "class"
    assert method.scope.lookup_parent == method.binding_scope
    assert method.binding_scope.span.line == 1
    for line, route, kind in [(11, "enclosing", "function"), (15, "global", "module")]:
        evidence = facts[line, 12]
        assert evidence.route == route
        assert evidence.binding_scope.kind == kind
        assignment, = [op for op in evidence.scope.operations if op.kind == "alias_assignment"]
        assert assignment.binding_scope == evidence.binding_scope


def test_definition_headers_and_same_line_lambdas(scan_facts):
    import sys

    source = (
        "@decorate()\ndef f(x: annotation() = default()):\n    body()\n"
        "(lambda: first())(); (lambda: second())()\n"
    )
    facts, _, _, _ = scan_facts(source)
    assert facts[1, 1].scope.identity.kind == "module"
    assert facts[2, 24].scope.identity.kind == "module"
    annotation = facts[2, 9]
    if sys.version_info >= (3, 14):
        assert annotation.limitation == "unsupported_annotation_scope"
    else:
        assert annotation.scope.identity.kind == "module"
    assert facts[3, 4].scope.identity.kind == "function"
    first, second = sorted(
        (item for item in facts.values() if item.name in ("first", "second")), key=lambda e: e.name)
    assert first.scope.identity.kind == second.scope.identity.kind == "lambda"
    assert first.scope.identity != second.scope.identity
    assert first.scope.identity.span.line == second.scope.identity.span.line == 4


def test_implicit_comprehension_scope_and_enclosing_walrus(scan_facts):
    import symtable

    source = "def wrapper():\n    [(saved := fn()) for fn in make()]\n    saved()\n"
    facts, _, _, _ = scan_facts(source)
    outer, = symtable.symtable(source, "probe.py", "exec").get_children()
    assert outer.lookup("saved").is_local()
    inner = next(value for value in facts.values() if value.name == "fn")
    iterable = next(value for value in facts.values() if value.name == "make")
    result = facts[3, 4]
    assert inner.route == "local" and inner.scope.identity.kind == "comprehension"
    assert iterable.scope.identity == result.scope.identity
    assert result.route == "local"
    write, = [op for op in result.scope.operations if op.kind == "named_expression_write" and op.name == "saved"]
    assert write.binding_scope == result.scope.identity
    assert write.evaluation_scope == inner.scope.identity


def test_declaration_anchors_owners_and_shared_symbols(scan_facts):
    from dataclasses import FrozenInstanceError

    source = ("def f(): pass\ndef f(): pass\nclass Owner:\n    def item(self): one()\n"
              "class Owner:\n    def item(self): two()\nf(); f()\n")
    facts, spans, scanner, _ = scan_facts(source)
    left, right = facts[7, 0], facts[7, 5]
    assert spans[7, 0] != spans[7, 5]
    assert left.scope.identity == right.scope.identity
    declarations = [d for d in left.scope.declarations if d.name == "f"]
    assert [d.symbol.declaration_position for d in declarations] == [(1, 0), (2, 0)]
    assert all(scanner.project_index.get_definition(d.symbol) is not None for d in declarations)
    owners = [d.scope for d in left.scope.declarations if d.name == "Owner"]
    method_queries = [v for v in facts.values() if v.name in ("one", "two")]
    assert {q.scope.parent for q in method_queries} == set(owners)
    assert len(set(owners)) == 2
    for owner in owners:
        assert owner.kind == "class"
    with pytest.raises(FrozenInstanceError):
        left.scope.declarations = ()
    assert facts["wrong_span"].limitation == "call_span_not_indexed"


def test_binding_facts_require_completed_fresh_index_and_stable_bytes(scan_facts):
    facts, spans, scanner, plugin = scan_facts("f()\ndef f(): pass\n")
    assert facts[1, 0].route == "module"
    assert plugin._lexical_facts(spans[1, 0]).limitation == "no_sealed_analysis"
    scanner.scan()
    assert facts[1, 0].limitation == "no_sealed_analysis"


def test_failed_index_acknowledgment_blocks_lexical_facts(scan_facts, monkeypatch):
    from dr_source.plugins.python.plugin import PythonAstAnalyzer

    original = PythonAstAnalyzer.index

    def index(plugin, file, project):
        original(plugin, file, project)
        raise OSError("injected post-registration failure")

    monkeypatch.setattr(PythonAstAnalyzer, "index", index)
    facts, _, _, _ = scan_facts("f()\n")
    assert facts[1, 0].limitation == "incomplete_registration"


@pytest.mark.parametrize("source, mutated, reason", [
    ("f()\n", True, "source_changed"),
    (b"# \xff\nf()\n", False, "unverifiable_source"),
])
def test_unverifiable_source_has_no_lexical_proof(scan_facts, source, mutated, reason):
    before = (lambda path: path.write_text("changed()\n")) if mutated else None
    facts, _, _, _ = scan_facts(source, before=before)
    evidence = next(value for key, value in facts.items() if isinstance(key, tuple))
    assert evidence.limitation == reason
    assert evidence.route is None


def test_lexical_budget_does_not_change_subprocess_receipt(scan_facts, monkeypatch):
    from dr_source.plugins.python import lexical_facts

    monkeypatch.setattr(lexical_facts, "_MAX_NODES", 2)
    facts, spans, scanner, plugin = scan_facts("f(1, 2, 3)\n")
    assert facts[1, 0].limitation == "lexical_resource_exhaustion"
    with scanner.analysis_context._indexing.analyzing(plugin, spans[1, 0].file):
        assert scanner.analysis_context._indexing.complete_for(plugin)


def test_special_class_capture_declines(scan_facts):
    facts, _, _, _ = scan_facts("class Owner:\n    def method(self):\n        __class__()\n")
    assert facts[3, 8].limitation == "special_class_capture"


def test_version_specific_type_alias_declines_annotation_scope(scan_facts):
    import ast

    if not hasattr(ast, "TypeAlias"):
        pytest.skip("type alias syntax requires Python 3.12")
    facts, _, _, _ = scan_facts("type Alias = source()\nAlias()\n")
    assert facts[1, 13].limitation == "unsupported_annotation_scope"
    assert facts[2, 0].scope.names == frozenset({"Alias"})


def test_pattern_capture_classification(scan_facts):
    import ast

    if not hasattr(ast, "Match"):
        pytest.skip("pattern syntax requires Python 3.10")
    facts, _, _, _ = scan_facts("def f():\n    name()\n    match value:\n        case {'key': name}: pass\n")
    assert facts[2, 4].route == "local"
    assert any(op.kind == "pattern_capture" and op.name == "name" for op in facts[2, 4].scope.operations)


def test_class_body_fallback_is_distinct_from_method_lookup(scan_facts):
    facts, _, _, _ = scan_facts(
        "class Owner:\n    name()\n    def method(self):\n        name()\n")
    body, method = facts[2, 4], facts[4, 8]
    assert (body.route, body.class_namespace_first, body.builtin_fallback) == ("class", True, True)
    assert (method.route, method.class_namespace_first, method.builtin_fallback) == ("global", False, True)


def test_full_reference_structural_observations_keep_callable_decisions_unavailable():
    report = run([], reference="M04")
    assert report["execution_counts"] == {"completed": 66, "error": 0, "expected_index_failure": 2}
    assert report["semantic"]["acceptance"] == "fail"
    structure = report["lexical_structure"]
    assert structure["contexts"] == 44
    assert len(structure["exact"]) == 43
    assert structure["lookup_boundary"] == ["builtin-int"]
    assert structure["incorrect"] == structure["unavailable"] == []
    call_rows = [row for row in report["cases"] if row["query"]["kind"] == "call"]
    assert {row["production_evidence"]["observation"]["decision"] for row in call_rows} == {"unavailable"}
    assert all(row["production_evidence"]["observation"]["identity"] is None
               and not row["production_evidence"]["invocation_context_verified"] for row in call_rows)
    call_metrics = report["semantic"]["domains"]["call"]
    assert (call_metrics["lexical_sites"], call_metrics["unavailable"], call_metrics["justified"]) == (43, 44, 0)


def test_conditional_declaration_does_not_fabricate_shared_symbol(scan_facts):
    facts, _, scanner, _ = scan_facts("if flag:\n    def run(): pass\nrun()\n")
    declaration, = facts[3, 0].scope.declarations
    assert declaration.name == "run" and declaration.symbol is None
    assert declaration.scope.span.line == 2
    assert scanner.project_index.find_candidates("run", language="python") == []
    conditional, = [op for op in facts[3, 0].scope.operations if op.kind == "conditional"]
    assert (conditional.span.line, conditional.span.end_line) == (1, 2)


@pytest.mark.parametrize("body, call_line", [
    ("    x: (y := 1)\n    y()\n", 3),
    ("    y()\n    x: (y := 1)\n", 2),
])
def test_local_annotation_walrus_only_classifies_name(scan_facts, body, call_line):
    import symtable

    source = "def f():\n" + body
    table, = symtable.symtable(source, "probe.py", "exec").get_children()
    assert table.lookup("y").is_local()
    facts, _, _, _ = scan_facts(source)
    evidence = facts[call_line, 4]
    assert evidence.route == "local"
    classification, = [op for op in evidence.scope.operations if op.name == "y"]
    assert classification.kind == "annotation_classification"
    assert classification.value is None
    assert classification.evaluation_scope.kind == "annotation"


@pytest.mark.parametrize("source,line,column", [
    ("class C[T]:\n    def method(self):\n        T()\n", 3, 8),
    ("def outer[T]():\n    def inner():\n        T()\n", 3, 8),
    ("class C[T]:\n    def method(self):\n        def inner():\n            T()\n", 4, 12),
])
def test_generic_environment_blocks_unproven_global_route(scan_facts, source, line, column):
    import ast
    import symtable

    if not hasattr(ast, "TypeAlias"):
        pytest.skip("generic syntax requires Python 3.12")
    inner_name = "inner" if "def inner" in source else "method"

    def all_tables(table):
        yield table
        for child in table.get_children():
            yield from all_tables(child)

    tables = all_tables(symtable.symtable(source, "probe.py", "exec"))
    inner, = [table for table in tables if table.get_name() == inner_name]
    assert inner.lookup("T").is_free()
    facts, _, _, _ = scan_facts(source)
    assert (facts[line, column].route, facts[line, column].limitation) == (
        None, "unsupported_type_parameter_scope")


def test_local_annotation_does_not_claim_lambda_bindings(scan_facts):
    import symtable

    source = "def f():\n    x: (lambda: ((hidden := 1), hidden()))\n    hidden()\n    x()\n"
    outer, = symtable.symtable(source, "probe.py", "exec").get_children()
    assert outer.lookup("hidden").is_global()
    assert outer.lookup("x").is_local()

    def find_lambda(table):
        if table.get_name() == "lambda":
            return table
        for child in table.get_children():
            candidate = find_lambda(child)
            if candidate is not None:
                return candidate
        return None

    assert find_lambda(outer).lookup("hidden").is_local()
    facts, _, _, _ = scan_facts(source)
    hidden = next(item for (key, item) in facts.items() if isinstance(key, tuple) and key[0] == 2)
    assert hidden.route == "local"
    assert hidden.scope.identity.kind == "lambda"
    assert hidden.scope.parent.kind == "annotation"
    assert facts[3, 4].route == "global"
    x = facts[4, 4]
    assert x.route == "local"
    x_record, = [op for op in x.scope.operations if op.name == "x"]
    assert x_record.kind == "bare_annotation" and x_record.value is None
