import ast
import logging
import os
from typing import Any, List
from dr_source.api import AnalyzerPlugin, Vulnerability
from dr_source.core.context import AnalysisContext
from dr_source.core.diagnostics import ResolutionDiagnosticConflict
from dr_source.core.knowledge_base import KnowledgeBaseLoader
from .binding_evidence import ImportEnvironment, ModuleEvidence, QueryKind, SourceSpan
from .call_binding import CallEnvironment, InvocationContext, observe_call
from .lexical_facts import LexicalObservation
from .taint_visitor import PythonTaintVisitor
from .project_context import PythonProjectContext

logger = logging.getLogger(__name__)

class PythonAstAnalyzer(AnalyzerPlugin):
    def __init__(self):
        self.kb = KnowledgeBaseLoader()
        self.analysis_context = None
        self.python_context = None

    def prepare(self, context: AnalysisContext) -> None:
        self.analysis_context = context

    @property
    def name(self) -> str:
        return "Python AST Analyzer"

    def index(self, file_path: str, project_index: Any):
        """Register top-level Python functions for inter-file analysis."""
        try:
            with open(file_path, "rb") as source:
                raw = source.read()
            tree = ast.parse(raw.decode("utf-8", errors="ignore"), filename=file_path)
            if self.python_context is None:
                root = project_index.project_root or os.path.dirname(os.path.abspath(file_path))
                self.python_context = PythonProjectContext(root)
            if self.analysis_context is not None:
                path = os.path.abspath(file_path)
                modules = self.python_context.module_evidence
                modules.register(path, raw, tree)
                self.python_context.lexical_evidence.register(path, modules.sources[path], tree)
            registered = self.python_context.register_file(file_path, tree)
            for node in tree.body:
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    project_index.register_function(
                        node.name, file_path, node, "python",
                        declaration_position=(node.lineno, node.col_offset),
                    )
            if registered and self.analysis_context is not None:
                self.analysis_context._indexing.register(self, file_path)
        except (OSError, SyntaxError) as error:
            logger.error(f"Error indexing Python file {file_path}: {error}")

    def _import_evidence(self, kind: QueryKind, span: SourceSpan, environment: ImportEnvironment):
        """Query the current sealed Python scan. Legacy decisions never consume it."""
        context = self.analysis_context
        if context is None:
            return None
        modules = (self.python_context.module_evidence if self.python_context is not None
                   else ModuleEvidence(context.project_root))
        files = context._indexing._current_files_for(self, span.file)
        return modules.query(kind, span, environment, files, context.project_index)

    def _lexical_facts(self, span: SourceSpan) -> LexicalObservation:
        context = self.analysis_context
        files = context._indexing._current_files_for(self, span.file) if context else None
        if files is None or self.python_context is None:
            return LexicalObservation(limitation="no_sealed_analysis")
        source = self.python_context.module_evidence.sources.get(span.file)
        return self.python_context.lexical_evidence.query(span, files[1], source)

    def _call_binding(self, span: SourceSpan, environment: CallEnvironment, invocation: InvocationContext):
        context = self.analysis_context
        if context is None or self.python_context is None:
            return None
        files = context._indexing._current_files_for(self, span.file)
        return observe_call(self.python_context, context.project_index, files, span, environment, invocation)

    def analyze(self, file_path: str) -> List[Vulnerability]:
        findings = []
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                code = f.read()
            
            tree = ast.parse(code)
            all_vuln_types = self.kb.get_all_vuln_types()
            indexing_complete = (
                self.analysis_context is not None and self.analysis_context._indexing.complete_for(self)
            )
            
            # 1. Structural Analysis (Perform once per file)
            structural_visitor = PythonTaintVisitor(
                [], [], [], current_file=file_path, python_context=self.python_context
            )
            structural_visitor.visit(tree)
            for v in structural_visitor.vulnerabilities:
                findings.append(Vulnerability(
                    file_path=v["file_path"],
                    line_number=v["line"],
                    vulnerability_type=v["sink"],
                    message=v["trace"][0],
                    severity="HIGH",
                    plugin_name=self.name
                ))

            # 2. Taint Analysis (Perform for each category)
            for vuln_type in all_vuln_types:
                sources = self.kb.get_lang_ast_sources(vuln_type, "python")
                sinks = self.kb.get_lang_ast_sinks(vuln_type, "python")
                sanitizers = self.kb.get_lang_ast_sanitizers(vuln_type, "python")

                if not sinks:
                    continue

                rules = self.kb.get_detector_rules(vuln_type)
                severity = rules.get("severity", "MEDIUM").upper()
                evaluate_inline_sources = vuln_type == "SQL_INJECTION"
                python_context = self.python_context
                if evaluate_inline_sources and python_context is None:
                    # Standalone SQL analysis has no indexing phase to collect imports.
                    python_context = PythonProjectContext(os.path.dirname(os.path.abspath(file_path)))
                    python_context.register_file(file_path, tree)
                visitor = PythonTaintVisitor(
                    sources,
                    sinks,
                    sanitizers,
                    analysis_context=self.analysis_context,
                    current_file=file_path,
                    python_context=python_context,
                    structural_analysis=False,
                    evaluate_inline_sources=evaluate_inline_sources,
                    model_command_arguments=vuln_type == "COMMAND_INJECTION" and indexing_complete,
                )
                
                visitor.visit(tree)

                for v in visitor.vulnerabilities:
                    if "inline_source" in v:
                        message = f"Taint flow from inline source '{v['inline_source']}' to sink '{v['sink']}'"
                    else:
                        message = f"Taint flow from source to sink '{v['sink']}' via variable '{v['variable']}'"
                    findings.append(Vulnerability(
                        file_path=v["file_path"],
                        line_number=v["line"],
                        vulnerability_type=f"{vuln_type} (AST Taint)",
                        message=message,
                        severity=severity,
                        trace=v["trace"],
                        plugin_name=self.name
                    ))
        except ResolutionDiagnosticConflict:
            raise
        except Exception as e:
            logger.error(f"Error analyzing {file_path} with Python AST Analyzer: {e}")

        return findings

    def get_supported_extensions(self) -> List[str]:
        return [".py"]
