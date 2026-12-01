"""Private Python evidence for imports under a bounded source-loader model."""

import _imp
import ast
import hashlib
import io
import stat
import sys
import tokenize
import warnings
from dataclasses import dataclass
from pathlib import Path
from typing import Literal, Optional, Tuple, Union

from dr_source.core.project_index import ProjectIndex, SymbolId

_MAX_SOURCE_BYTES = 1024 * 1024
_MAX_MODULE_DEPTH = 32

Decision = Literal["justified", "ambiguous", "unsupported", "unknown", "unbound"]
QueryKind = Literal["provider", "member"]


@dataclass(frozen=True)
class ImportEnvironment:
    """An explicit assumption, supplied by the caller, about the import environment.

    The ordinary single-root model assumes source-file loading under that
    root, with no competing native, bytecode-only, cached, or external
    providers, custom hooks, or prior application mutation. Interpreter
    builtin and frozen conflicts are checked separately. A fresh application
    entry does not imply an empty interpreter module cache.
    """

    root: str
    python_version: Tuple[int, int]
    ordinary_single_root: bool
    requester_entry: Literal["fresh_top_level", "package", "unknown"] = "unknown"


@dataclass(frozen=True)
class SourceSpan:
    file: str
    line: int
    column: int
    end_line: int
    end_column: int


@dataclass(frozen=True)
class ImportSite:
    span: SourceSpan
    module: str
    member: Optional[str]
    alias: Optional[str]
    level: int
    clear_prefix: bool


@dataclass(frozen=True)
class Provider:
    module: str
    file: str
    kind: Literal["module", "package"]


@dataclass(frozen=True)
class Limitation:
    kind: Literal["missing_evidence", "unsupported_semantics", "resource_exhaustion"]
    detail: str


@dataclass(frozen=True)
class Coverage:
    indexing: Literal["complete", "incomplete", "unavailable"]
    import_environment: Literal["established", "unknown"]
    limitations: Tuple[Limitation, ...] = ()
    required_files: Tuple[str, ...] = ()


@dataclass(frozen=True)
class ProviderEvidence:
    environment: ImportEnvironment
    decision: Decision
    reason: Optional[str]
    site: Optional[ImportSite]
    coverage: Coverage
    identity: Optional[Provider] = None
    discovered: Tuple[Provider, ...] = ()
    compatible: Tuple[Provider, ...] = ()


@dataclass(frozen=True)
class MemberEvidence:
    decision: Decision
    reason: Optional[str]
    provider: ProviderEvidence
    coverage: Coverage
    identity: Optional[SymbolId] = None
    discovered: Tuple[SymbolId, ...] = ()
    compatible: Tuple[SymbolId, ...] = ()


@dataclass(frozen=True)
class SourceFacts:
    digest: str
    invalid: Optional[str]
    initialization_blocker: Optional[str]
    imports: Tuple[ImportSite, ...]
    exports: Tuple[SymbolId, ...]


def _special(name: str) -> bool:
    return name.startswith("__") and name.endswith("__")


def source_facts(path: str, raw: bytes, tree: ast.Module) -> SourceFacts:
    """Extract once from the legacy indexer's tree. Compile without executing."""
    digest = hashlib.sha256(raw).hexdigest()
    if len(raw) > _MAX_SOURCE_BYTES:
        return SourceFacts(digest, "resource_exhaustion", None, (), ())
    try:
        raw.decode("utf-8")
        encoding, _ = tokenize.detect_encoding(io.BytesIO(raw).readline)
        if encoding != "utf-8":
            return SourceFacts(digest, "unverifiable_source", None, (), ())
        with warnings.catch_warnings():
            warnings.simplefilter("ignore", SyntaxWarning)
            warnings.simplefilter("ignore", DeprecationWarning)
            compile(tree, path, "exec", dont_inherit=True, optimize=0)
    except (SyntaxError, UnicodeError, ValueError):
        return SourceFacts(digest, "unverifiable_source", None, (), ())
    except (RecursionError, OverflowError):
        return SourceFacts(digest, "resource_exhaustion", None, (), ())

    imports = []
    exports = {}
    blocker = None
    for index, node in enumerate(tree.body):
        if (index == 0 and isinstance(node, ast.Expr) and isinstance(node.value, ast.Constant)
                and isinstance(node.value.value, str)):
            continue
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            span = SourceSpan(path, node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)
            for alias in node.names:
                if isinstance(node, ast.Import):
                    imports.append(ImportSite(span, alias.name, None, alias.asname, 0, blocker is None))
                else:
                    imports.append(ImportSite(span, node.module or "", alias.name, alias.asname,
                                              node.level, blocker is None))
        if not isinstance(node, ast.FunctionDef):
            blocker = blocker or type(node).__name__
            continue
        arguments = node.args
        parameters = (*arguments.posonlyargs, *arguments.args, *arguments.kwonlyargs,
                      arguments.vararg, arguments.kwarg)
        if node.name in exports:
            blocker = blocker or "repeated declaration"
        elif _special(node.name):
            blocker = blocker or "special module attribute"
        elif node.decorator_list:
            blocker = blocker or "decorator"
        elif arguments.defaults or any(default is not None for default in arguments.kw_defaults):
            blocker = blocker or "default argument"
        elif (node.returns is not None or any(arg is not None and arg.annotation is not None for arg in parameters)
              or getattr(node, "type_params", ())):
            blocker = blocker or "annotation or type parameter"
        exports[node.name] = SymbolId("python", path, node.name,
                                      declaration_position=(node.lineno, node.col_offset))

    return SourceFacts(digest, None, blocker, tuple(imports), tuple(exports.values()))


def _regular_source(path: Path) -> bool:
    """Avoid reading a symlink or non-source filesystem object."""
    return (path.resolve() == path and stat.S_ISREG(path.stat().st_mode))


def _snapshot_issue(path: str, facts: SourceFacts) -> Optional[str]:
    try:
        source = Path(path)
        if not _regular_source(source):
            return "unverifiable_source"
        with source.open("rb") as stream:
            current = stream.read(_MAX_SOURCE_BYTES + 1)
    except (OSError, RuntimeError):
        return "unverifiable_source"
    if len(current) > _MAX_SOURCE_BYTES:
        return "resource_exhaustion"
    return facts.invalid if hashlib.sha256(current).hexdigest() == facts.digest else "source_changed"


class ModuleEvidence:
    """Scan-local facts alongside the legacy first-provider map."""

    def __init__(self, root: str):
        self.root = Path(root)
        self.sources: dict[str, SourceFacts] = {}

    def register(self, path: str, raw: bytes, tree: ast.Module) -> None:
        self.sources[path] = source_facts(path, raw, tree)

    def _providers(self, parts: Tuple[str, ...], selected: frozenset[str]) -> Tuple[Provider, ...]:
        base = self.root.joinpath(*parts)
        paths = ((base.with_name(base.name + ".py"), "module"), (base / "__init__.py", "package"))
        # Selected files remain candidates after an indexing failure or removal.
        found = []
        for path, kind in paths:
            if str(path) not in selected:
                try:
                    path.lstat()
                except (FileNotFoundError, NotADirectoryError):
                    continue
            found.append(Provider(".".join(parts), str(path), kind))
        return tuple(found)

    def provider(self, span: SourceSpan, environment: ImportEnvironment,
                 files: Optional[Tuple[frozenset[str], frozenset[str]]],
                 kind: QueryKind) -> ProviderEvidence:
        site = None
        discovered = []
        required = []
        coverage = Coverage("unavailable", "unknown")
        established = (environment.ordinary_single_root and environment.root == str(self.root)
                       and environment.python_version == sys.version_info[:2])

        def outcome(decision, reason, detail, compatible=()):
            limitation = ("unsupported_semantics" if decision == "unsupported" else
                          "resource_exhaustion" if reason == "resource_exhaustion" else "missing_evidence")
            return ProviderEvidence(environment, decision, reason, site,
                                    Coverage(coverage.indexing, coverage.import_environment,
                                             (Limitation(limitation, detail),) if detail else (),
                                             tuple(required)),
                                    discovered=tuple(discovered), compatible=compatible)

        if files is None:
            return outcome("unknown", "incomplete_registration", "no fresh sealed analysis for this source")
        selected, completed = files
        coverage = Coverage("incomplete", "established" if established else "unknown")
        required.append(span.file)
        if span.file not in completed or span.file not in self.sources:
            return outcome("unknown", "incomplete_registration", "request source was not completely indexed")
        facts = self.sources[span.file]
        issue = _snapshot_issue(span.file, facts)
        if issue is not None:
            return outcome("unknown", issue, "request source snapshot cannot be verified")
        coverage = Coverage("complete", coverage.import_environment)
        matches = tuple(item for item in facts.imports if item.span == span)
        if len(matches) == 1:
            site = matches[0]
        if site is None or (kind == "member" and site.member in (None, "*")):
            return outcome("unsupported", "unsupported_import", "expected one direct import at the source span")
        if not established:
            return outcome("unknown", "unestablished_environment", "ordinary single-root environment not established")
        if site.level:
            return outcome("unknown", "missing_relative_import_anchor", "relative package anchor not established")
        if environment.requester_entry != "fresh_top_level" or Path(span.file).parent != self.root:
            return outcome("unknown", "unverified_requester_entry", "fresh root-level application entry not established")
        if not site.clear_prefix:
            return outcome("unknown", "unverified_request_prefix", "prior statements may affect the import environment")
        return self._resolve_site(site, environment, files)

    def _resolve_site(self, site: ImportSite, environment: ImportEnvironment,
                      files: Tuple[frozenset[str], frozenset[str]]) -> ProviderEvidence:
        """Resolve the provider portion of an already checked import operation."""
        selected, completed = files
        required = [site.span.file]
        discovered = []
        coverage = Coverage("complete", "established")

        def outcome(decision, reason, detail, compatible=()):
            limitation = ("unsupported_semantics" if decision == "unsupported" else
                          "resource_exhaustion" if reason == "resource_exhaustion" else "missing_evidence")
            return ProviderEvidence(environment, decision, reason, site,
                                    Coverage(coverage.indexing, coverage.import_environment,
                                             (Limitation(limitation, detail),) if detail else (),
                                             tuple(required)),
                                    discovered=tuple(discovered), compatible=compatible)

        parts = tuple(site.module.split("."))
        if len(parts) > _MAX_MODULE_DEPTH:
            return outcome("unknown", "resource_exhaustion", "module nesting limit exceeded")
        if not all(part.isidentifier() for part in parts):
            return outcome("unsupported", "unsupported_import", "invalid module component")
        for depth in range(1, len(parts) + 1):
            prefix = parts[:depth]
            try:
                alternatives = self._providers(prefix, selected)
            except OSError:
                coverage = Coverage("incomplete", coverage.import_environment)
                return outcome("unknown", "unverifiable_source", "provider directory could not be inspected")
            discovered.extend(alternatives)
            module = ".".join(prefix)
            if module in sys.builtin_module_names or _imp.is_frozen(module):
                return outcome("unknown", "competing_interpreter_provider", "builtin or frozen provider may precede source")
            required.extend(p.file for p in alternatives if p.file not in required)
            if any(p.file not in completed or p.file not in self.sources for p in alternatives):
                coverage = Coverage("incomplete", coverage.import_environment)
                return outcome("unknown", "incomplete_registration", "module or package registration incomplete")
            for provider in alternatives:
                issue = _snapshot_issue(provider.file, self.sources[provider.file])
                if issue is not None:
                    coverage = Coverage("incomplete", coverage.import_environment)
                    return outcome("unknown", issue, "provider source snapshot cannot be verified")
            if len(alternatives) > 1:
                return outcome("ambiguous", "module_collision", None, alternatives)
            if not alternatives:
                if self.root.joinpath(*prefix).is_dir():
                    return outcome("unsupported", "unsupported_namespace_layout", "namespace package directory")
                return outcome("unknown", "unverified_external_provider", "no project provider under import root")
            provider, = alternatives
            ancestor = depth < len(parts)
            if ancestor and provider.kind != "package":
                return outcome("unsupported", "unsupported_namespace_layout", "ancestor is not an ordinary package")
            blocker = self.sources[provider.file].initialization_blocker
            if blocker is not None:
                reason = ("unsupported_package_initialization" if provider.kind == "package"
                          else "unsupported_provider_initialization")
                return outcome("unsupported", reason, blocker)

        return ProviderEvidence(environment, "justified", None, site,
                                Coverage("complete", "established", required_files=tuple(required)),
                                provider, tuple(discovered), (provider,))

    def query(self, kind: QueryKind, span: SourceSpan, environment: ImportEnvironment,
              files: Optional[Tuple[frozenset[str], frozenset[str]]],
              index: ProjectIndex) -> Union[ProviderEvidence, MemberEvidence]:
        if kind not in ("provider", "member"):
            raise ValueError("only provider and member queries are supported")
        provider = self.provider(span, environment, files, kind)
        if kind == "provider":
            return provider
        return self._member(provider, index)

    def _member(self, provider: ProviderEvidence, index: ProjectIndex) -> MemberEvidence:
        site = provider.site
        candidates = ()
        if site is not None and site.member not in (None, "*"):
            candidates = tuple(item.symbol_id for item in index.find_candidates(site.member, language="python"))
        if provider.identity is None:
            # Provider ambiguity is retained in provider evidence. It cannot
            # stand in for an exact set of compatible member declarations.
            decision = "unknown" if provider.decision == "ambiguous" else provider.decision
            return MemberEvidence(decision, provider.reason, provider, provider.coverage, discovered=candidates)
        symbol = next((item for item in self.sources[provider.identity.file].exports
                       if item.name == site.member), None)
        if symbol is None:
            if provider.identity.kind == "package" or _special(site.member):
                reason = "package_or_implicit_member_unverified"
                coverage = Coverage("complete", "established", (Limitation("missing_evidence", reason),),
                                    provider.coverage.required_files)
                return MemberEvidence("unknown", reason, provider, coverage, discovered=candidates)
            return MemberEvidence("unbound", "missing_member", provider, provider.coverage, discovered=candidates)
        definition = index.get_definition(symbol)
        if (definition is None or definition.symbol_id != symbol
                or not isinstance(definition.node, ast.FunctionDef)):
            coverage = Coverage("incomplete", "established", (Limitation("missing_evidence", "declaration absent"),),
                                provider.coverage.required_files)
            return MemberEvidence("unknown", "incomplete_registration", provider, coverage, discovered=candidates)
        return MemberEvidence("justified", None, provider, provider.coverage, symbol, candidates, (symbol,))
