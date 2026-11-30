from pathlib import Path
from textwrap import dedent

import pytest

from dr_source.core.knowledge_base import KnowledgeBaseLoader
from dr_source.plugins.python.plugin import PythonAstAnalyzer


@pytest.fixture
def analyze(tmp_path, monkeypatch):
    factory = Path(__file__).resolve().parents[2] / "dr_source/config/knowledge_base.yaml"
    monkeypatch.setattr(KnowledgeBaseLoader, "_get_default_search_paths", lambda *args: [str(factory)])
    target = tmp_path / "app.py"

    def scan(body, category="SQL_INJECTION (AST Taint)"):
        target.write_text("from flask import request\n" + dedent(body).lstrip("\n"), encoding="utf-8")
        return target, [
            finding for finding in PythonAstAnalyzer().analyze(str(target))
            if finding.vulnerability_type == category
        ]

    return scan


@pytest.mark.parametrize(("body", "source_line"), [
    ("cursor.execute(request.args.get('query'))", 2),
    ("""
        cursor.execute(
            "SELECT id FROM items WHERE name = '"
            + request.args.get('name')
            + "'"
        )
    """, 4),
    ("""
        cursor.execute(
            f"SELECT id FROM items WHERE name = '{request.args.get('name')}'"
        )
    """, 3),
], ids=["direct", "concatenation", "f-string"])
def test_inline_source_reaches_sql_text(analyze, body, source_line):
    path, findings = analyze(body)
    assert [
        (finding.vulnerability_type, finding.file_path, finding.line_number,
         finding.plugin_name, finding.severity, finding.message, finding.trace)
        for finding in findings
    ] == [
        ("SQL_INJECTION (AST Taint)", str(path), 2, "Python AST Analyzer", "HIGH",
         "Taint flow from inline source 'request.args.get' to sink 'cursor.execute'",
         [f"Tainted by request.args.get at line {source_line}", "Reached cursor.execute at line 2"])
    ]


@pytest.mark.parametrize("sql_expression", [
    "prefix + \"'\"",
    "prefix + request.args.get('suffix')",
], ids=["assigned", "assigned-and-inline"])
def test_assigned_source_keeps_existing_finding(analyze, sql_expression):
    path, findings = analyze(f"prefix = request.args.get('name')\ncursor.execute({sql_expression})")
    assert [
        (finding.file_path, finding.line_number, finding.plugin_name, finding.message, finding.trace)
        for finding in findings
    ] == [
        (str(path), 3, "Python AST Analyzer",
         "Taint flow from source to sink 'cursor.execute' via variable 'prefix'",
         ["Tainted by request.args.get at line 2"])
    ]


@pytest.mark.parametrize("body", [
    "cursor.execute('SELECT id FROM items WHERE name = ?', (request.args.get('name'),))",
    "value = request.args.get('name')\ncursor.execute('SELECT id FROM items WHERE name = ?', (value,))",
    "cursor.execute('SELECT id FROM items')",
    '''cursor.execute("SELECT 'request.args.get'")''',
    "cursor.execute(myrequest.args.get('query'))",
    "cursor.execute(custom_request.args.get('query'))",
    "cursor.execute(client.request.args.get('query'))",
    "cursor.execute(request().args.get('query'))",
    """
        def constant_value(value):
            return "SELECT id FROM items"

        cursor.execute(constant_value(request.args.get('name')))
    """,
    """cursor.execute(f"SELECT id FROM items WHERE id = {int(request.args.get('id'))}")""",
    """RawSQL("SELECT id FROM items WHERE name = %s", params=(request.args.get('name'),))""",
], ids=[
    "inline-bound", "assigned-bound", "constant", "source-like-literal", "similar-name",
    "custom-name", "suffix", "computed-receiver", "constant-wrapper", "integer-conversion",
    "keyword-bound",
])
def test_sql_text_has_no_inline_source_flow(analyze, body):
    _, findings = analyze(body)
    assert findings == []


def test_inline_expression_evaluation_is_disabled_for_command_rules(analyze):
    _, findings = analyze(
        "import os\nos.system(request.args.get('command'))",
        category="COMMAND_INJECTION (AST Taint)",
    )
    assert findings == []
