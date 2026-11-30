"""Characterize current SQL findings. Security labels are independent of the assertions."""

from pathlib import Path
from typing import NamedTuple

import pytest

from dr_source.core.knowledge_base import KnowledgeBaseLoader
from dr_source.plugins.python.plugin import PythonAstAnalyzer

CATEGORY = "SQL_INJECTION (AST Taint)"
REQUEST = "request.args.get('value')"
QUERY = "'SELECT id FROM items WHERE id = '"
METHODS = {
    "constant": ("'15'", "safe"),
    "identity": ("value", "vulnerable"),
    "derived": ("value + ' + 0'", "vulnerable"),
}


class Case(NamedTuple):
    id: str
    ground_truth: str
    source: str
    trace: tuple


def cases():
    for name, (result, ground_truth) in METHODS.items():
        definition = [
            "class Recorder:",
            "    def escape(self, value):",
            f"        return {result}",
            "custom = Recorder()",
        ]
        yield from wrapper_cases(name, ground_truth, definition)
    yield from wrapper_cases("external", "unknown", ["import external_adapter as custom"])

    for assigned in (True, False):
        mode = "assigned" if assigned else "inline"
        setup = ["from flask import request", "import html"]
        if assigned:
            setup.append(f"value = {REQUEST}")
        argument = "value" if assigned else REQUEST
        trace = (
            "Tainted by request.args.get at line 3",
            f"Preserved SQL taint through html.escape at line {len(setup) + 1}",
            f"Propagated to escaped at line {len(setup) + 1}",
            f"Reached cursor.execute at line {len(setup) + 2}",
        )
        yield Case(f"html-{mode}", "vulnerable", "\n".join([
            *setup, f"escaped = html.escape({argument})", f"cursor.execute({QUERY} + escaped)",
        ]), trace)
        yield Case(f"integer-{mode}", "safe", "\n".join([
            *setup, f"number = int({argument})", "cursor.execute(f'SELECT id FROM items WHERE id = {number}')",
        ]), ())


def wrapper_cases(name, ground_truth, definition):
    setup = ["from flask import request", *definition]
    for assigned in (True, False):
        mode = "assigned" if assigned else "inline"
        lines = list(setup)
        trace = ()
        if assigned:
            lines.append(f"value = {REQUEST}")
            trace = (
                f"Tainted by request.args.get at line {len(lines)}",
                f"Propagated to escaped at line {len(lines) + 1}",
            )
        argument = "value" if assigned else REQUEST
        lines.extend((f"escaped = custom.escape({argument})", f"cursor.execute({QUERY} + escaped)"))
        yield Case(f"{name}-{mode}", ground_truth, "\n".join(lines), trace)


@pytest.mark.parametrize("case", list(cases()), ids=lambda case: case.id)
def test_characterize_current_sql_wrapper_findings(tmp_path, monkeypatch, case):
    factory = Path(__file__).resolve().parents[2] / "dr_source/config/knowledge_base.yaml"
    monkeypatch.setattr(KnowledgeBaseLoader, "_get_default_search_paths", lambda *args: [str(factory)])
    target = tmp_path / "app.py"
    target.write_text(case.source + "\n", encoding="utf-8")

    # This records observations, including the known FP and known inline FNs.
    observed = [
        (f.vulnerability_type, f.file_path, f.line_number, f.plugin_name, f.message, tuple(f.trace))
        for f in PythonAstAnalyzer().analyze(str(target))
        if f.vulnerability_type == CATEGORY
    ]
    expected = []
    if case.trace:
        expected.append((
            CATEGORY, str(target), len(case.source.splitlines()), "Python AST Analyzer",
            "Taint flow from source to sink 'cursor.execute' via variable 'escaped'", case.trace,
        ))
    assert observed == expected
