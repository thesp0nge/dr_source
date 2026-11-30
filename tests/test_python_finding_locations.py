import ast
from pathlib import Path

import pytest

from dr_source.core.knowledge_base import KnowledgeBaseLoader
from dr_source.core.scanner import Scanner
from dr_source.plugins.python.plugin import PythonAstAnalyzer
from dr_source.plugins.python.taint_visitor import PythonTaintVisitor

COMMAND = "COMMAND_INJECTION (AST Taint)"
SQL = "SQL_INJECTION (AST Taint)"
ANALYZER = "Python AST Analyzer"
SOURCE = "value = request.args.get('value')\n"


@pytest.fixture
def scan_python(tmp_path, monkeypatch):
    factory = Path(__file__).resolve().parents[1] / "dr_source/config/knowledge_base.yaml"
    monkeypatch.setattr(KnowledgeBaseLoader, "_get_default_search_paths", lambda *args: [str(factory)])

    def load_python(scanner):
        scanner.extension_map = {".py": [PythonAstAnalyzer()]}

    monkeypatch.setattr(Scanner, "load_plugins", load_python)

    def scan(files):
        for name, code in files.items():
            (tmp_path / name).write_text(code, encoding="utf-8")
        scanner = Scanner(str(tmp_path))
        return scanner, scanner.scan()

    return scan


def locations(findings):
    return [(f.vulnerability_type, f.file_path, f.line_number, f.plugin_name) for f in findings]


def caller(module, argument="value"):
    return (
        "from flask import request\n"
        f"from {module} import render\n\n"
        f"{SOURCE}"
        f"render({argument})\n"
    )


def test_explicit_import_command_finding_points_to_callee_sink(tmp_path, scan_python):
    _, result = scan_python({
        "caller.py": caller("renderer"),
        "renderer.py": "import os\ndef render(value):\n    os.system(value)\n",
    })
    assert locations(result.findings) == [(COMMAND, str(tmp_path / "renderer.py"), 3, ANALYZER)]
    assert result.findings[0].trace == [
        "Tainted by request.args.get at line 4",
        "Passed to render() in renderer.py at line 5",
    ]


def test_explicit_import_constant_input_has_no_finding(scan_python):
    _, result = scan_python({
        "caller.py": caller("renderer", "'fixed'"),
        "renderer.py": "import os\ndef render(value):\n    os.system(value)\n",
    })
    assert result.findings == ()


def test_equivalent_sinks_in_different_files_remain_distinct(tmp_path, scan_python):
    _, result = scan_python({
        "caller.py": (
            "from flask import request\nfrom alpha import first\nfrom beta import second\n"
            f"{SOURCE}first(value)\nsecond(value)\n"
        ),
        "alpha.py": "import os\ndef first(value):\n    os.system(value)\n",
        "beta.py": "import os\ndef second(value):\n    os.system(value)\n",
    })
    assert locations(result.findings) == [
        (COMMAND, str(tmp_path / name), 3, ANALYZER) for name in ("alpha.py", "beta.py")
    ]


def test_same_sink_identity_from_multiple_callers_is_deduplicated(tmp_path, scan_python):
    _, result = scan_python({
        "first.py": caller("renderer"),
        "second.py": "\n" + caller("renderer"),
        "renderer.py": "import os\ndef render(value):\n    os.system(value)\n",
    })
    assert locations(result.findings) == [(COMMAND, str(tmp_path / "renderer.py"), 3, ANALYZER)]
    assert result.findings[0].trace in (
        ["Tainted by request.args.get at line 4", "Passed to render() in renderer.py at line 5"],
        ["Tainted by request.args.get at line 5", "Passed to render() in renderer.py at line 6"],
    )


def test_direct_and_recursive_hits_share_identity_but_distinct_lines_survive(tmp_path, scan_python):
    scanner, result = scan_python({
        "caller.py": caller("renderer"),
        "renderer.py": (
            "import os\nfrom flask import Flask\napp = Flask(__name__)\n"
            "@app.get('/render')\ndef render(value):\n    os.system(value)\n    os.popen(value)\n"
        ),
    })
    expected = [(COMMAND, str(tmp_path / "renderer.py"), line, ANALYZER) for line in (6, 7)]
    analyzer = scanner.extension_map[".py"][0]
    assert locations(analyzer.analyze(str(tmp_path / "caller.py"))) == expected
    assert locations(analyzer.analyze(str(tmp_path / "renderer.py"))) == expected
    assert locations(result.findings) == expected


@pytest.mark.parametrize(("name", "code", "category", "line"), [
    ("command", "import os\nfrom flask import request\n" + SOURCE + "os.system(value)\n", COMMAND, 4),
    ("keyword", "import subprocess\nfrom flask import request\n" + SOURCE + "subprocess.run(args=value)\n", COMMAND, 4),
    ("assigned_sql", "from flask import request\n" + SOURCE + "cursor.execute(value)\n", SQL, 3),
    ("inline_sql", "from flask import request\ncursor.execute(request.args.get('value'))\n", SQL, 2),
    ("html_sql", "import html\nfrom flask import request\ncursor.execute(html.escape(request.args.get('value')))\n", SQL, 3),
    ("structural", "from django import forms\nclass RecordForm(forms.ModelForm):\n    class Meta:\n        fields = '__all__'\n", "MASS_ASSIGNMENT", 4),
])
def test_direct_finding_locations(tmp_path, scan_python, name, code, category, line):
    filename = name + ".py"
    _, result = scan_python({filename: code})
    assert [location for location in locations(result.findings) if location[0] == category] == [
        (category, str(tmp_path / filename), line, ANALYZER)
    ]


def test_standalone_visitor_without_file_reports_line_only():
    visitor = PythonTaintVisitor(["request.args.get"], [{"name": "os.system", "args": [0]}], [])
    visitor.visit(ast.parse(SOURCE + "os.system(value)\n"))
    assert visitor.get_vulnerabilities() == [{
        "sink": "os.system", "variable": "value", "line": 2,
        "trace": ["Tainted by request.args.get at line 1"],
    }]
