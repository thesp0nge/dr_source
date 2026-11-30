from pathlib import Path

import pytest

from dr_source.core.knowledge_base import KnowledgeBaseLoader
from dr_source.core.scanner import Scanner
from dr_source.plugins.python.plugin import PythonAstAnalyzer

CATEGORY = "COMMAND_INJECTION (AST Taint)"
IMPORTS = "import subprocess\nfrom flask import request\n"
SOURCE = "value = request.args.get('value', '')\n"
VECTOR = "subprocess.run(['/bin/echo', '--', value], shell=False)\n"


@pytest.fixture
def scan_commands(tmp_path, monkeypatch):
    factory = Path(__file__).resolve().parents[1] / "dr_source/config/knowledge_base.yaml"
    monkeypatch.setattr(KnowledgeBaseLoader, "_get_default_search_paths", lambda *args: [str(factory)])

    def load_python(scanner):
        scanner.extension_map = {".py": [PythonAstAnalyzer()]}

    monkeypatch.setattr(Scanner, "load_plugins", load_python)

    def scan(code, **peers):
        for file, source in {"app.py": code, **peers}.items():
            (tmp_path / file).write_text(source, encoding="utf-8")
        return [
            (f.vulnerability_type, Path(f.file_path).relative_to(tmp_path).as_posix(),
             f.line_number, f.plugin_name, f.message, f.trace)
            for f in Scanner(str(tmp_path)).scan().findings
            if f.vulnerability_type == CATEGORY
        ]

    return scan


def finding(line, sink="subprocess.run", *, file="app.py", source=3, trace=None):
    return (
        CATEGORY, file, line, "Python AST Analyzer",
        f"Taint flow from source to sink '{sink}' via variable 'value'",
        trace if trace is not None else [f"Tainted by request.args.get at line {source}"],
    )


def test_fixed_echo_data_argument_is_not_command_injection(scan_commands):
    assert scan_commands(IMPORTS + SOURCE + VECTOR) == []


def test_same_source_in_shell_command_is_reported(scan_commands):
    assert scan_commands(IMPORTS + SOURCE + "subprocess.run('/bin/echo ' + value, shell=True)\n") == [
        finding(4)
    ]


@pytest.mark.parametrize("call", [
    "subprocess.run(('/bin/echo', '--', value), shell=False)",
    "subprocess.run(['/bin/echo', 'fixed'], shell=False)",
])
def test_supported_echo_vectors(scan_commands, call):
    assert scan_commands(IMPORTS + SOURCE + call + "\n") == []


def test_suppression_does_not_clear_taint(scan_commands):
    assert scan_commands(IMPORTS + SOURCE + VECTOR + "import os\nos.system(value)\n") == [
        finding(6, "os.system")
    ]


def test_vector_passed_through_variable_retains_legacy_finding(scan_commands):
    observed = scan_commands(IMPORTS + SOURCE + "argv = ['/bin/echo', value]\nsubprocess.run(argv, shell=False)\n")
    assert observed == [(
        CATEGORY, "app.py", 5, "Python AST Analyzer",
        "Taint flow from source to sink 'subprocess.run' via variable 'argv'",
        ["Tainted by request.args.get at line 3", "Propagated to argv at line 4"],
    )]


def test_nested_operation_is_still_evaluated(scan_commands):
    assert scan_commands(
        IMPORTS + SOURCE + "import os\nsubprocess.run(['/bin/echo', str(os.system(value))], shell=False)\n"
    ) == [finding(5, "os.system")]


@pytest.mark.parametrize("call", [
    "subprocess.run([value, 'fixed'], shell=False)",
    "subprocess.run(['/bin/sh', '-c', value], shell=False)",
    "subprocess.run(['/usr/bin/python3', '-c', value], shell=False)",
    "subprocess.run(['/bin/echo', 'fixed'], shell=False, executable=value)",
    "subprocess.run(['/bin/echo', value], shell=mode)",
    "subprocess.run(['/bin/cat', value], shell=False)",
    "subprocess.run(*[['/bin/echo', value]], shell=False)",
    "subprocess.run(['/bin/echo', *value], shell=False)",
    "subprocess.run(['/bin/echo', value], shell=False, **options)",
    "subprocess.run(['/bin/echo', value])",
    "subprocess.run(['/bin/echo', value], shell=False, capture_output=True)",
    "subprocess.run([argv, value], shell=False)",
], ids=[
    "dynamic-executable", "shell-interpreter", "language-interpreter", "executable-override",
    "unknown-shell", "unmodeled-executable", "starred-arguments", "starred-vector",
    "keyword-expansion", "default-shell", "extra-option", "unknown-executable-binding",
])
def test_legacy_findings_retained_for_other_invocations(scan_commands, call):
    assert scan_commands(IMPORTS + SOURCE + call + "\n") == [finding(4)]


@pytest.mark.parametrize(("program", "line", "source"), [
    ("import other as subprocess\nfrom flask import request\n" + SOURCE + VECTOR, 4, 3),
    (IMPORTS + "def show(subprocess):\n    " + SOURCE + "    " + VECTOR, 5, 4),
    (IMPORTS + "def show():\n    subprocess = other\n    " + SOURCE + "    " + VECTOR, 6, 5),
    (IMPORTS + "subprocess = other\n" + SOURCE + VECTOR, 5, 4),
    (IMPORTS + "subprocess.run = replacement\n" + SOURCE + VECTOR, 5, 4),
    (IMPORTS + "alias = subprocess\nalias.run = replacement\n" + SOURCE + VECTOR, 6, 5),
    (IMPORTS + "from alternate import *\n" + SOURCE + VECTOR, 5, 4),
    (IMPORTS + "setattr(subprocess, 'run', replacement)\n" + SOURCE + VECTOR, 5, 4),
    (IMPORTS + "setup_patch('subprocess.run')\n" + SOURCE + VECTOR, 5, 4),
    ("from flask import request\n" + SOURCE + VECTOR + "import subprocess\n", 3, 2),
])
def test_binding_uncertainty_retains_legacy_finding(scan_commands, program, line, source):
    assert scan_commands(program) == [finding(line, source=source)]


def test_project_local_subprocess_retains_finding(scan_commands):
    assert scan_commands(IMPORTS + SOURCE + VECTOR, **{"subprocess.py": "def run(args, **kwargs):\n    pass\n"}) == [
        finding(4)
    ]


def test_replacement_in_another_indexed_module_retains_finding(scan_commands):
    assert scan_commands(
        IMPORTS + SOURCE + VECTOR, **{"patcher.py": "import subprocess\nsubprocess.run = replacement\n"}
    ) == [finding(4)]


def test_recursive_visitor_keeps_execution_model_and_other_sink_location(scan_commands):
    assert scan_commands(
        "from flask import request\nfrom helper import show\n" + SOURCE + "show(value)\n",
        **{"helper.py": IMPORTS + "import os\ndef show(value):\n    " + VECTOR + "    os.system(value)\n"},
    ) == [finding(
        6, "os.system", file="helper.py",
        trace=["Tainted by request.args.get at line 3", "Passed to show() in helper.py at line 4"],
    )]


def test_standalone_analyzer_without_project_binding_evidence_retains_finding(tmp_path, monkeypatch):
    factory = Path(__file__).resolve().parents[1] / "dr_source/config/knowledge_base.yaml"
    monkeypatch.setattr(KnowledgeBaseLoader, "_get_default_search_paths", lambda *args: [str(factory)])
    file = tmp_path / "app.py"
    file.write_text(IMPORTS + SOURCE + VECTOR, encoding="utf-8")
    assert [
        (f.vulnerability_type, f.file_path, f.line_number, f.plugin_name)
        for f in PythonAstAnalyzer().analyze(str(file)) if f.vulnerability_type == CATEGORY
    ] == [(CATEGORY, str(file), 4, "Python AST Analyzer")]


def test_legacy_inline_command_source_miss_is_outside_this_model(scan_commands):
    assert scan_commands(
        IMPORTS + "subprocess.run(request.args.get('value', ''), shell=True)\n"
    ) == []
