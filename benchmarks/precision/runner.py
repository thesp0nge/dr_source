"""Run the precision corpus against the checkout's real Scanner."""

import argparse
import hashlib
import importlib.metadata
import json
import logging
import os
import platform
import subprocess
import sys
import tempfile
from pathlib import Path
from unittest.mock import patch

import dr_source
from dr_source.core.knowledge_base import KnowledgeBaseLoader
from dr_source.core.scanner import Scanner
from dr_source.core.utils import TimeoutException
from .manifest import load_manifest, project_files
from .scoring import score, summarize

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
MANIFEST = HERE / "manifest.json"
RULES = Path(dr_source.__file__).resolve().parent / "config" / "knowledge_base.yaml"
# The shipped analyzers that accept Python files. Restrict entry points so
# installed third-party plugins cannot affect results or initiate network I/O.
PLUGINS = {
    "python_ast": "dr_source.plugins.python.plugin:PythonAstAnalyzer",
    "regex_all": "dr_source.plugins.regex.plugin:RegexAnalyzer",
    "pattern_matcher": "dr_source.plugins.pattern.plugin:PatternAnalyzer",
}
DEPENDENCIES = (
    "pyyaml", "platformdirs", "tqdm", "tree-sitter", "tree-sitter-java",
    "tree-sitter-javascript", "tree-sitter-php", "tree-sitter-ruby",
)
HASH_SEED = "0"
RESOLUTION_WARNINGS = (
    "Unsupported or unresolved Python import binding",
    "Ambiguous or unresolved Python symbol",
    "Ambiguous function",
)


class ScanWarnings(logging.Handler):
    def __init__(self):
        super().__init__(logging.WARNING)
        self.failures = []
        self.resolution_warnings = []

    def emit(self, record):
        message = record.getMessage()
        if (record.levelno == logging.WARNING
                and record.name == "dr_source.plugins.python.taint_visitor"
                and message.startswith(RESOLUTION_WARNINGS)):
            self.resolution_warnings.append(message)
            return
        lower = message.lower()
        if "timed out" in lower:
            kind = "timeout"
        elif "syntaxerror" in lower or "invalid syntax" in lower or "error indexing python file" in lower:
            kind = "python_input_error"
        elif record.levelno >= logging.ERROR:
            kind = "engine_error"
        else:
            kind = "engine_warning"
        self.failures.append({"kind": kind, "message": message})


def serialized_finding(finding, target):
    path = Path(finding.file_path).resolve()
    # An external or unattributed path cannot match a project operation.
    file = path.relative_to(target).as_posix() if path.is_relative_to(target) else f"<outside>/{path.name}"
    return {
        "file": file, "line": finding.line_number,
        "category": finding.vulnerability_type.partition(" (")[0],
        "type": finding.vulnerability_type, "plugin": finding.plugin_name,
        "severity": finding.severity, "message": finding.message.replace(str(target), "<project>"),
        "trace": [step.replace(str(target), "<project>") for step in finding.trace],
    }


def scan_case(case, root, database_directory):
    target = (root / case["target"]).resolve()
    expected_files = project_files(target)
    entries = [
        importlib.metadata.EntryPoint(name=name, value=value, group="dr_source.plugins")
        for name, value in PLUGINS.items()
    ]
    logs = ScanWarnings()
    logger = logging.getLogger("dr_source")
    findings = []
    logger.addHandler(logs)
    try:
        with patch.dict(os.environ, {"DR_SOURCE_DB_DIRECTORY": str(database_directory)}), \
                patch("dr_source.core.scanner.importlib.metadata.entry_points", return_value=entries), \
                patch.object(KnowledgeBaseLoader, "_get_default_search_paths", return_value=[str(RULES)]):
            scanner = Scanner(str(target), timeout=10)
            result = scanner.scan()
        if result.metrics.files_selected != len(expected_files):
            logs.failures.append({
                "kind": "selection_mismatch",
                "message": f"Selected {result.metrics.files_selected} of {len(expected_files)} fixture files",
            })
        findings = [serialized_finding(finding, target) for finding in result.findings]
    except Exception as error:
        logs.failures.append({
            "kind": "timeout" if isinstance(error, TimeoutException) else "scan_exception",
            "message": f"{type(error).__name__}: {error}",
        })
    finally:
        logger.removeHandler(logs)

    def relative_message(message):
        return message.replace(str(target), "<project>").replace(
            str(database_directory.resolve()), "<database>"
        ).replace(str(ROOT), "<checkout>")

    for failure in logs.failures:
        failure["message"] = relative_message(failure["message"])
    return score(case, findings, logs.failures, map(relative_message, logs.resolution_warnings))


def corpus_digest(cases, manifest):
    digest = hashlib.sha256()
    paths = {manifest}
    for case in cases:
        paths.update(project_files(manifest.parent / case["target"]))
    for path in sorted(paths):
        identity = path.relative_to(manifest.parent).as_posix().encode("utf-8")
        digest.update(identity + b"\0" + hashlib.sha256(path.read_bytes()).digest())
    return digest.hexdigest()


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def run(case_ids):
    cases = load_manifest(MANIFEST)
    missing = set(case_ids) - {case["id"] for case in cases}
    if missing:
        raise ValueError(f"unknown case IDs: {', '.join(sorted(missing))}")
    if RULES != ROOT / "dr_source/config/knowledge_base.yaml" or not RULES.is_file():
        raise ValueError("run against the checkout's DRSource source and factory rules")
    selected = [case for case in cases if not case_ids or case["id"] in case_ids]
    metadata = {
        "version": importlib.metadata.version("dr_source"),
        "commit": git("rev-parse", "HEAD"),
        "engine_worktree_modified": bool(git("status", "--porcelain", "--untracked-files=all", "--", "dr_source", "pyproject.toml")),
        "python": platform.python_version(),
        "dependencies": {name: importlib.metadata.version(name) for name in DEPENDENCIES},
        "ruleset": "factory",
        "ruleset_sha256": hashlib.sha256(RULES.read_bytes()).hexdigest(),
        "corpus_sha256": corpus_digest(cases, MANIFEST),
        "analyzers": PLUGINS,
        "python_hash_seed": HASH_SEED,
    }
    with tempfile.TemporaryDirectory(prefix="drsource-precision-") as temporary:
        results = [scan_case(case, HERE, Path(temporary) / case["id"]) for case in selected]
    return {
        "schema_version": 1,
        "metadata": metadata,
        "valid": all(result["status"] == "completed" for result in results),
        "metrics": summarize(results),
        "cases": results,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", default=[], help="Run only this case ID (repeatable)")
    args = parser.parse_args()
    # Some visitor paths pick the first tainted name from a set. Freeze the
    # seed before Python starts to keep finding messages and traces repeatable.
    if os.environ.get("PYTHONHASHSEED") != HASH_SEED:
        os.execve(sys.executable, [sys.executable, "-m", "benchmarks.precision.runner", *sys.argv[1:]],
                  {**os.environ, "PYTHONHASHSEED": HASH_SEED})
    try:
        report = run(args.case)
    except (OSError, ValueError, importlib.metadata.PackageNotFoundError, subprocess.SubprocessError) as error:
        print(f"Benchmark infrastructure error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["valid"] else 2


if __name__ == "__main__":
    sys.exit(main())
