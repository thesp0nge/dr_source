from pathlib import Path
from textwrap import dedent

import pytest

from dr_source.core.knowledge_base import KnowledgeBaseLoader
from dr_source.plugins.python.plugin import PythonAstAnalyzer

CATEGORY = "SQL_INJECTION (AST Taint)"


@pytest.fixture
def analyze(tmp_path, monkeypatch):
    factory = Path(__file__).resolve().parents[2] / "dr_source/config/knowledge_base.yaml"
    search_paths = [str(factory)]
    monkeypatch.setattr(KnowledgeBaseLoader, "_get_default_search_paths", lambda *args: search_paths)
    path = tmp_path / "app.py"

    def scan(code, category=CATEGORY, *, overlay=None):
        if overlay is not None:
            overlay_path = tmp_path / "overlay.yaml"
            overlay_path.write_text(dedent(overlay), encoding="utf-8")
            search_paths.append(str(overlay_path))
        path.write_text(dedent(code).lstrip("\n") + "\n", encoding="utf-8")
        return path, [
            f for f in PythonAstAnalyzer().analyze(str(path))
            if f.vulnerability_type == category
        ]

    return scan


@pytest.mark.parametrize(("escaping", "setup", "expression", "line", "trace"), [
    (
        "from html import escape",
        "value = escape(request.args.get('value', ''))\n",
        "value", 4,
        ["Tainted by request.args.get at line 3", "Preserved SQL taint through html.escape at line 3",
         "Propagated to value at line 3", "Reached cursor.execute at line 4"],
    ),
    (
        "import html",
        "value = request.args.get('value', '')\nescaped = html.escape(value)\n",
        "escaped", 5,
        ["Tainted by request.args.get at line 3", "Preserved SQL taint through html.escape at line 4",
         "Propagated to escaped at line 4", "Reached cursor.execute at line 5"],
    ),
    (
        "import html",
        "",
        "html.escape(request.args.get('value', ''))", 3,
        ["Tainted by request.args.get at line 3", "Preserved SQL taint through html.escape at line 3",
         "Reached cursor.execute at line 3"],
    ),
    (
        "import html",
        "value = request.args.get('value', '')\n",
        "html.escape(value)", 4,
        ["Tainted by request.args.get at line 3", "Preserved SQL taint through html.escape at line 4",
         "Reached cursor.execute at line 4"],
    ),
], ids=["from-import-assignment", "qualified-assignment", "inline", "inline-assigned-input"])
def test_html_escaping_preserves_taint_in_sql_expression(analyze, escaping, setup, expression, line, trace):
    path, findings = analyze(
        f"{escaping}\nfrom flask import request\n{setup}"
        f'cursor.execute("SELECT id FROM items WHERE id = " + {expression})'
    )
    assert [
        (f.vulnerability_type, f.file_path, f.line_number, f.plugin_name, f.severity, f.trace)
        for f in findings
    ] == [(CATEGORY, str(path), line, "Python AST Analyzer", "HIGH", trace)]


@pytest.mark.parametrize("code", [
    """
        from html import escape
        from flask import request
        value = escape(request.args.get('value', ''))
        cursor.execute('SELECT id FROM items WHERE id = ?', (value,))
    """,
    """
        import html
        escaped = html.escape('15')
        cursor.execute('SELECT id FROM items WHERE id = ' + escaped)
    """,
    """
        from flask import request
        def escape(value):
            return '15'
        escaped = escape(request.args.get('value', ''))
        cursor.execute('SELECT id FROM items WHERE id = ' + escaped)
    """,
    """
        from flask import request
        from html import escape
        def escape(value):
            return '15'
        cursor.execute('SELECT id FROM items WHERE id = ' + escape(request.args.get('value', '')))
    """,
    """
        from flask import request
        class Recorder:
            def escape(self, value):
                return '15'
        custom = Recorder()
        cursor.execute('SELECT id FROM items WHERE id = ' + custom.escape(request.args.get('value', '')))
    """,
    """
        from flask import request
        import custom as html
        cursor.execute('SELECT id FROM items WHERE id = ' + html.escape(request.args.get('value', '')))
    """,
    """
        from flask import request
        import html
        def constant_value(value):
            return '15'
        cursor.execute('SELECT id FROM items WHERE id = ' + constant_value(html.escape(request.args.get('value', ''))))
    """,
    """
        from flask import request
        value = int(request.args.get('value', '0'))
        cursor.execute(f'SELECT id FROM items WHERE id = {value}')
    """,
], ids=[
    "parameter-bound", "escaped-constant", "unrelated-bare-name", "local-function-shadows-import",
    "unrelated-qualified-name", "contradictory-import", "constant-wrapper", "builtin-integer",
])
def test_html_escaping_does_not_introduce_sql_findings_in_safe_cases(analyze, code):
    _, findings = analyze(code)
    assert findings == []


def test_html_escape_model_is_sql_only(analyze):
    _, findings = analyze("""
        import html
        import os
        from flask import request
        text = html.escape(request.args.get('value', ''))
        os.system(text)
    """, "COMMAND_INJECTION (AST Taint)")
    assert findings == []


def test_explicit_sql_sanitizer_overlay_keeps_existing_precedence(analyze):
    _, findings = analyze("""
        import html
        from flask import request
        cursor.execute('SELECT id FROM items WHERE id = ' + html.escape(request.args.get('value', '')))
    """, overlay="""
        SQL_INJECTION:
          language_specific:
            python:
              ast_sanitizers: ["html.escape"]
    """)
    assert findings == []
