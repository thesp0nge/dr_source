"""Binding evidence and argument semantics for one Python CWE-78 sink."""

import ast
import os
from pathlib import Path
from typing import Dict, Optional, Set


_INDIRECT_BINDING_ACCESS = {
    "__dict__", "__getattribute__", "__import__", "__setattr__", "delattr",
    "eval", "exec", "getattr", "globals", "import_module", "locals",
    "meta_path", "modules", "path_hooks", "setattr", "vars",
}


def _run_receiver(call: ast.Call) -> Optional[ast.Name]:
    callee = call.func
    if (
        isinstance(callee, ast.Attribute) and callee.attr == "run"
        and isinstance(callee.value, ast.Name) and callee.value.id == "subprocess"
    ):
        return callee.value
    return None


def _file_binding(tree: ast.Module) -> tuple[Optional[int], bool]:
    """Collect a top-level import and reject unsupported uses without resolving scopes."""
    imports = {
        alias: statement.lineno
        for statement in tree.body if isinstance(statement, ast.Import)
        for alias in statement.names if alias.name == "subprocess" and alias.asname is None
    }
    if len(imports) > 1:
        return None, True

    direct_receivers = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            receiver = _run_receiver(node)
            if receiver is not None:
                direct_receivers.add(receiver)
        elif isinstance(node, ast.Name):
            if node.id in _INDIRECT_BINDING_ACCESS or (
                node.id == "subprocess" and node not in direct_receivers
            ):
                return None, True
        elif isinstance(node, ast.Attribute) and (
            node.attr in _INDIRECT_BINDING_ACCESS or node.attr == "path"
        ):
            return None, True
        elif isinstance(node, ast.ImportFrom):
            if (node.module or "").partition(".")[0] == "subprocess" or any(
                alias.name == "*" for alias in node.names
            ):
                return None, True
        elif isinstance(node, ast.alias):
            if node not in imports and (
                node.asname == "subprocess" or node.name.partition(".")[0] == "subprocess"
            ):
                return None, True
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if node.value == "subprocess" or node.value.startswith("subprocess."):
                return None, True
        elif (
            getattr(node, "name", None) == "subprocess"
            or getattr(node, "arg", None) == "subprocess"
            or getattr(node, "rest", None) == "subprocess"
            or isinstance(node, (ast.Global, ast.Nonlocal)) and "subprocess" in node.names
        ):
            # Parameters, definitions, exception names and pattern captures
            # bind names without an ast.Name assignment target.
            return None, True

    return next(iter(imports.values()), None), False


class SubprocessBindings:
    """Scan-local evidence for the unaliased standard-library module form."""

    def __init__(self, project_root: str):
        self._root = Path(project_root)
        self._imports: Dict[Path, int] = {}
        self._blocked: Set[Path] = set()

    def register_file(self, path: str, tree: ast.Module) -> bool:
        """Record binding evidence, including a veto, and return a receipt."""
        file = Path(path)
        import_line, blocked = _file_binding(tree)
        # An indexed same-name module anywhere may be selected by import paths.
        local_module = file.name == "subprocess.py" or (
            file.name == "__init__.py" and file.parent.name == "subprocess"
        )
        self._imports.pop(file, None)
        self._blocked.discard(file)
        if blocked or local_module:
            self._blocked.add(file)
        elif import_line is not None:
            for directory in (self._root, file.parent):
                if (directory / "subprocess.py").exists() or (
                    directory / "subprocess" / "__init__.py"
                ).exists():
                    self._blocked.add(file)
                    return True
            self._imports[file] = import_line
        return True

    def identifies_run(self, file_path: str, call: ast.Call) -> bool:
        import_line = self._imports.get(Path(os.path.abspath(file_path)))
        return (
            not self._blocked and import_line is not None and import_line < call.lineno
            and _run_receiver(call) is not None
        )


def is_echo_data_vector(call: ast.Call) -> bool:
    """Recognize a direct POSIX /bin/echo vector with explicit shell=False."""
    if len(call.args) != 1 or len(call.keywords) != 1:
        return False
    shell = call.keywords[0]
    if shell.arg != "shell" or not isinstance(shell.value, ast.Constant) or shell.value.value is not False:
        return False
    vector = call.args[0]
    if not isinstance(vector, (ast.List, ast.Tuple)) or not vector.elts:
        return False
    executable = vector.elts[0]
    return (
        isinstance(executable, ast.Constant) and executable.value == "/bin/echo"
        and not any(isinstance(arg, ast.Starred) for arg in vector.elts)
    )
