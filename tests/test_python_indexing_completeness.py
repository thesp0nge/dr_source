import builtins
from pathlib import Path

import pytest

from dr_source.core.knowledge_base import KnowledgeBaseLoader
from dr_source.core.project_index import ProjectIndex
from dr_source.core.scanner import Scanner
from dr_source.core.utils import TimeoutException
from dr_source.plugins.python import plugin as python_plugin
from dr_source.plugins.python.plugin import PythonAstAnalyzer
from dr_source.plugins.python.subprocess_model import SubprocessBindings

APP = """import subprocess
from flask import request
value = request.args.get('value')
subprocess.run(['/bin/echo', '--', value], shell=False)
"""
CONFLICT = "import subprocess\nsubprocess.run = replacement\n"
CATEGORY = "COMMAND_INJECTION (AST Taint)"


@pytest.fixture
def project(tmp_path, monkeypatch):
    factory = Path(__file__).resolve().parents[1] / "dr_source/config/knowledge_base.yaml"
    monkeypatch.setattr(KnowledgeBaseLoader, "_get_default_search_paths", lambda *args: [str(factory)])

    def load_python(scanner):
        scanner.extension_map = {".py": [PythonAstAnalyzer()]}

    monkeypatch.setattr(Scanner, "load_plugins", load_python)
    (tmp_path / "app.py").write_text(APP, encoding="utf-8")
    return tmp_path


def command_locations(scanner):
    return [
        (f.vulnerability_type, f.file_path, f.line_number, f.plugin_name)
        for f in scanner.scan().findings if f.vulnerability_type == CATEGORY
    ]


def expected_finding(project):
    return [(CATEGORY, str(project / "app.py"), 4, "Python AST Analyzer")]


def test_fresh_complete_clean_and_conflicting_projects(project):
    peer = project / "peer.py"
    peer.write_text("ordinary = 1\n", encoding="utf-8")
    assert command_locations(Scanner(str(project))) == []
    peer.write_text(CONFLICT, encoding="utf-8")
    assert command_locations(Scanner(str(project))) == expected_finding(project)


def test_parse_failure_disables_suppression(project, caplog):
    (project / "peer.py").write_text(CONFLICT + "def broken(\n", encoding="utf-8")
    assert command_locations(Scanner(str(project))) == expected_finding(project)
    assert "Error indexing Python file" in caplog.text


def test_read_failure_disables_suppression(project, monkeypatch, caplog):
    (project / "peer.py").write_text(CONFLICT, encoding="utf-8")

    def open_source(path, *args, **kwargs):
        if Path(path).name == "peer.py":
            raise PermissionError("injected read denial")
        return builtins.open(path, *args, **kwargs)

    monkeypatch.setattr(python_plugin, "open", open_source, raising=False)
    assert command_locations(Scanner(str(project))) == expected_finding(project)
    assert "injected read denial" in caplog.text


@pytest.mark.parametrize(("error", "message"), [
    (RuntimeError, "Indexing failed"),
    (TimeoutException, "Indexing timed out"),
    (KeyboardInterrupt, "Indexing interrupted"),
])
def test_failed_indexing_of_conflicting_peer_disables_suppression(project, monkeypatch, caplog, error, message):
    (project / "peer.py").write_text(CONFLICT, encoding="utf-8")
    index = PythonAstAnalyzer.index

    def index_peer(self, path, project_index):
        if Path(path).name == "peer.py":
            raise error("injected indexing failure")
        return index(self, path, project_index)

    monkeypatch.setattr(PythonAstAnalyzer, "index", index_peer)
    assert command_locations(Scanner(str(project))) == expected_finding(project)
    assert message in caplog.text


def test_missing_binding_registration_disables_suppression(project, monkeypatch):
    (project / "peer.py").write_text(CONFLICT, encoding="utf-8")
    register = SubprocessBindings.register_file

    def register_file(self, path, tree):
        if Path(path).name != "peer.py":
            return register(self, path, tree)

    monkeypatch.setattr(SubprocessBindings, "register_file", register_file)
    assert command_locations(Scanner(str(project))) == expected_finding(project)


@pytest.mark.parametrize("error", [RuntimeError, TimeoutException])
def test_failure_after_binding_registration_does_not_count_as_success(project, monkeypatch, error):
    (project / "peer.py").write_text("ordinary = 1\n", encoding="utf-8")
    index = PythonAstAnalyzer.index

    def index_peer(self, path, project_index):
        index(self, path, project_index)
        if Path(path).name == "peer.py":
            raise error("injected failure after registration")

    monkeypatch.setattr(PythonAstAnalyzer, "index", index_peer)
    assert command_locations(Scanner(str(project))) == expected_finding(project)


@pytest.mark.parametrize("error", [OSError, SyntaxError])
def test_internally_caught_symbol_registration_failure_disables_suppression(
    project, monkeypatch, caplog, error,
):
    (project / "peer.py").write_text("def helper():\n    pass\n", encoding="utf-8")

    def fail_registration(self, *args, **kwargs):
        raise error("injected symbol registration failure")

    monkeypatch.setattr(ProjectIndex, "register_function", fail_registration)
    findings = command_locations(Scanner(str(project)))
    assert "Error indexing Python file" in caplog.text
    assert "injected symbol registration failure" in caplog.text
    assert findings == expected_finding(project)


def test_previous_scan_registration_cannot_cover_a_failed_peer(project, monkeypatch):
    peer = project / "peer.py"
    peer.write_text("ordinary = 1\n", encoding="utf-8")
    scanner = Scanner(str(project))
    assert command_locations(scanner) == []
    peer.write_text(CONFLICT, encoding="utf-8")
    index = PythonAstAnalyzer.index

    def index_peer(self, path, project_index):
        if Path(path).name == "peer.py":
            raise TimeoutException("injected reindex timeout")
        return index(self, path, project_index)

    monkeypatch.setattr(PythonAstAnalyzer, "index", index_peer)
    assert command_locations(scanner) == expected_finding(project)
