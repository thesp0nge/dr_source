"""Observation-only straight-line call binding for a bounded Python subset."""

import ast
import builtins
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Literal, Optional, Tuple, Union

from dr_source.core.project_index import SymbolId

from .binding_evidence import ImportEnvironment, ImportSite, Provider, SourceSpan, _snapshot_issue
from .lexical_facts import Declaration, LexicalObservation, ScopeId

_MAX_STEPS = 128
_MAX_FRAMES = 4
_MAX_BINDINGS = 128
_MAX_FILES = 32
_MAX_PROJECT_SYMBOLS = 4096
_MAX_CANDIDATES = 32



@dataclass(frozen=True)
class InvocationContext:
    entry: Literal["fresh_module", "abstract_module", "unknown_invocation", "direct_frame"]
    anchors: Tuple[SourceSpan, ...] = ()


@dataclass(frozen=True)
class Builtin:
    name: str


Target = Union[Declaration, Builtin]


@dataclass(frozen=True)
class CallEnvironment:
    imports: ImportEnvironment
    ordinary_builtins: bool


@dataclass(frozen=True)
class CallEvidence:
    decision: Literal["justified", "unbound", "unknown", "unsupported"]
    reason: Optional[str]
    lexical: LexicalObservation
    environment: CallEnvironment
    context: InvocationContext
    target: Optional[Target] = None
    discovered: Tuple[SymbolId, ...] = ()
    compatible: Tuple[Target, ...] = ()
    required_files: Tuple[str, ...] = ()
    verified_frames: Tuple[Tuple[SourceSpan, ScopeId], ...] = ()
    origin: Optional[SourceSpan] = None
    detail: Optional[str] = None
    import_sites: Tuple[ImportSite, ...] = ()
    prefix_operations: Tuple[SourceSpan, ...] = ()
    indexing_complete: bool = False
    environment_established: bool = False


@dataclass(frozen=True)
class _Value:
    kind: Literal["function", "builtin", "module", "unknown", "noncallable", "absent", "unverified"]
    identity: Optional[Union[Declaration, Builtin, Provider]] = None
    origin: Optional[SourceSpan] = None


_ABSENT = _Value("absent")


class _Decline(Exception):
    def __init__(self, reason, origin=None, detail=None, *, unsupported=False):
        self.decision = "unsupported" if unsupported else "unknown"
        self.reason = reason
        self.origin = origin
        self.detail = detail


def _span(file, node):
    return SourceSpan(file, node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)


def _special(name):
    return name.startswith("__") and name.endswith("__")


def _statement_call(stmt):
    if isinstance(stmt, (ast.Expr, ast.Return)):
        value = stmt.value
    elif (isinstance(stmt, ast.Assign) and len(stmt.targets) == 1
          and isinstance(stmt.targets[0], ast.Name)):
        value = stmt.value
    else:
        return None
    return value if isinstance(value, ast.Call) else None


class _Evaluation:
    """A query-local prefix interpreter. No body runs without an exact frame."""

    def __init__(self, context, index, files, span, environment, invocation):
        self.lexical = context.lexical_evidence
        self.modules = context.module_evidence
        self.index = index
        self.files = files
        self.span = span
        self.environment = environment
        self.invocation = invocation
        self.context_files = set()
        self.valid_files = set()
        self.verified_frames = []
        self.imports = []
        self.prefix_operations = []
        self.states: Dict[ScopeId, Dict[str, _Value]] = {}
        self.discovered = ()
        self.observed = LexicalObservation()
        self.steps = 0
        self.environment_established = False

    def indexed(self, path):
        if path not in self.context_files and len(self.context_files) >= _MAX_FILES:
            raise _Decline("resource_exhaustion", detail="source dependency limit")
        self.context_files.add(path)
        if self.files is None or path not in self.files[1]:
            raise _Decline("incomplete_registration")
        facts = self.modules.sources.get(path)
        snapshot = self.lexical._files.get(path)
        if facts is None:
            raise _Decline("incomplete_registration")
        if path not in self.valid_files:
            issue = _snapshot_issue(path, facts)
            if issue:
                raise _Decline(issue)
            self.valid_files.add(path)
        if snapshot is None:
            raise _Decline(self.lexical._failures.get(path, "lexical_facts_unavailable"))
        return snapshot

    def step(self):
        self.steps += 1
        if self.steps > _MAX_STEPS:
            raise _Decline("resource_exhaustion", detail="prefix operation limit")

    def ordinary_function(self, declaration):
        indexed = self.indexed(declaration.scope.source.file)
        node = indexed.definitions[declaration.scope]
        if not isinstance(node, ast.FunctionDef):
            return False
        args = node.args
        parameters = (*args.posonlyargs, *args.args, *args.kwonlyargs, args.vararg, args.kwarg)
        return (not node.decorator_list and not args.defaults and not any(args.kw_defaults)
                and node.returns is None and not any(arg and arg.annotation for arg in parameters)
                and not getattr(node, "type_params", ())
                and not indexed.scopes[declaration.scope].limitations
                and not indexed.scopes[declaration.scope].contains_suspension)

    def export(self, provider, name, origin):
        if provider.kind == "package":
            raise _Decline("unverified_exported_member", origin, "submodule loading may replace package attributes")
        indexed = self.indexed(provider.file)
        symbol = next((item for item in self.modules.sources[provider.file].exports if item.name == name), None)
        if symbol is None:
            raise _Decline("unverified_exported_member", origin)
        definition = self.index.get_definition(symbol)
        if definition is None or not isinstance(definition.node, ast.FunctionDef):
            raise _Decline("incomplete_registration", origin)
        declaration = next((d for d in indexed.scopes[indexed.module].declarations if d.symbol == symbol), None)
        if declaration is None:
            raise _Decline("incomplete_registration", origin)
        if not self.ordinary_function(declaration):
            raise _Decline("unsupported_definition", origin, unsupported=True)
        return _Value("function", declaration, origin)

    def import_operation(self, scope, stmt, origin):
        # The provider subquery checks directories and initialization. This
        # interpreter alone establishes entry and each earlier prefix effect.
        if scope.kind != "module" or len(stmt.names) != 1:
            raise _Decline("unsupported_execution_prefix", origin, unsupported=True)
        alias = stmt.names[0]
        if isinstance(stmt, ast.ImportFrom):
            if stmt.level or alias.name == "*" or stmt.module == "__future__":
                raise _Decline("unsupported_execution_prefix", origin, unsupported=True)
            site = ImportSite(origin, stmt.module, alias.name, alias.asname, stmt.level, False)
        else:
            if "." in alias.name and alias.asname is None:
                raise _Decline("unsupported_execution_prefix", origin, unsupported=True)
            site = ImportSite(origin, alias.name, None, alias.asname, 0, False)
        self.imports.append(site)
        evidence = self.modules._resolve_site(site, self.environment.imports, self.files)
        for file in evidence.coverage.required_files:
            if file not in self.context_files and len(self.context_files) >= _MAX_FILES:
                raise _Decline("resource_exhaustion", origin, "source dependency limit")
            self.context_files.add(file)
        if evidence.identity is None:
            detail = evidence.coverage.limitations[0].detail if evidence.coverage.limitations else None
            raise _Decline(evidence.reason, origin, detail, unsupported=evidence.decision == "unsupported")
        self.valid_files.update(evidence.coverage.required_files)
        value = (self.export(evidence.identity, site.member, origin) if site.member is not None
                 else _Value("module", evidence.identity, origin))
        self.write(scope, alias.asname or alias.name, value, origin)

    def destination(self, scope, name):
        indexed = self.lexical._files[scope.source.file]
        facts = indexed.scopes[scope]
        if scope.kind == "module" or name in facts.globals:
            return indexed.module
        current = facts
        if name in facts.names and name not in facts.nonlocals:
            return scope
        while current.lookup_parent is not None and current.lookup_parent.kind != "module":
            if current.lookup_limitation:
                raise _Decline(current.lookup_limitation, unsupported=True)
            current = indexed.scopes[current.lookup_parent]
            if current.limitations:
                raise _Decline(current.limitations[0], unsupported=True)
            if name in current.globals:
                break
            if name in current.names and name not in current.nonlocals:
                return current.identity
        if name in facts.nonlocals:
            raise _Decline("unknown_enclosing_value")
        return indexed.module

    def write(self, scope, name, value, origin):
        if _special(name):
            raise _Decline("unsupported_namespace_effect", origin, unsupported=True)
        target = self.destination(scope, name)
        if target not in self.states:
            raise _Decline("unknown_enclosing_value", origin)
        state = self.states[target]
        if name not in state and sum(map(len, self.states.values())) >= _MAX_BINDINGS:
            raise _Decline("resource_exhaustion", origin, "binding state limit")
        state[name] = value

    def read(self, scope, name):
        destination = self.destination(scope, name)
        if destination not in self.states:
            raise _Decline("unknown_enclosing_value")
        value = self.states[destination].get(name, _ABSENT)
        if value is not _ABSENT or destination.kind != "module":
            return value
        if _special(name) or not self.environment.ordinary_builtins:
            return _Value("unverified")
        if name == "int" and vars(builtins).get(name) is type(0):
            return _Value("builtin", Builtin(name))
        return _Value("unknown") if name in vars(builtins) else _ABSENT

    def advance(self, scope, stmt, first):
        origin = _span(scope.source.file, stmt)
        self.prefix_operations.append(origin)
        if isinstance(stmt, (ast.Pass, ast.Global, ast.Nonlocal)):
            return
        if (first and isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Constant)
                and isinstance(stmt.value.value, str)):
            return
        if isinstance(stmt, (ast.Import, ast.ImportFrom)):
            self.import_operation(scope, stmt, origin)
            return
        if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
            indexed = self.lexical._files[scope.source.file]
            declaration = next((item for item in indexed.scopes[scope].declarations if item.scope.span == origin), None)
            if declaration is None or not self.ordinary_function(declaration):
                raise _Decline("unsupported_definition", origin, unsupported=True)
            self.write(scope, stmt.name, _Value("function", declaration, origin), origin)
            return
        if isinstance(stmt, ast.ClassDef):
            raise _Decline("unsupported_class_execution", origin, unsupported=True)
        if isinstance(stmt, ast.Assign):
            if len(stmt.targets) != 1 or not isinstance(stmt.targets[0], ast.Name):
                raise _Decline("unsupported_namespace_effect", origin, unsupported=True)
            if isinstance(stmt.value, ast.Name):
                value = self.read(scope, stmt.value.id)
                if value.kind in ("absent", "unverified"):
                    detail = ("assignment RHS is unbound" if value.kind == "absent"
                              else "assignment RHS availability is unverified")
                    raise _Decline("unsupported_execution_prefix", _span(origin.file, stmt.value), detail)
            elif isinstance(stmt.value, ast.Constant):
                value = _Value("noncallable", origin=origin)
            elif isinstance(stmt.value, ast.Call):
                raise _Decline("unknown_intervening_effect", _span(origin.file, stmt.value))
            else:
                raise _Decline("unsupported_execution_prefix", origin, unsupported=True)
            self.write(scope, stmt.targets[0].id, value, origin)
            return
        if isinstance(stmt, ast.Delete) and len(stmt.targets) == 1 and isinstance(stmt.targets[0], ast.Name):
            name = stmt.targets[0].id
            destination = self.destination(scope, name)
            if _special(name) or destination not in self.states or name not in self.states[destination]:
                raise _Decline("unsupported_execution_prefix", origin, "deletion is not a known binding removal")
            del self.states[destination][name]
            return
        if (scope.kind == "function" and isinstance(stmt, ast.AnnAssign)
                and isinstance(stmt.target, ast.Name) and stmt.value is None):
            return
        if type(stmt).__name__ in ("If", "For", "While", "Try", "TryStar", "Match", "With", "AsyncFor", "AsyncWith"):
            raise _Decline("unsupported_control_flow", origin, unsupported=True)
        if isinstance(stmt, ast.Expr) and isinstance(stmt.value, ast.Call):
            raise _Decline("unknown_intervening_effect", _span(origin.file, stmt.value))
        raise _Decline("unsupported_execution_prefix", origin, unsupported=True)

    def prefix(self, scope, body, site):
        if scope.source.file != site.file:
            raise _Decline("unknown_invocation", site, "cross-file frame proof is outside the subset")
        for i, stmt in enumerate(body):
            self.step()
            call = _statement_call(stmt)
            if call is not None and _span(site.file, call) == site:
                return call
            stmt_span = _span(site.file, stmt)
            if (stmt_span.end_line, stmt_span.end_column) > (site.line, site.column):
                raise _Decline("unsupported_callable_expression", site, unsupported=True)
            self.advance(scope, stmt, i == 0)
        raise _Decline("unknown_invocation", site, "anchor was not reached")

    def callable(self, scope, call):
        expr = call.func
        site = _span(scope.source.file, call)
        if isinstance(expr, ast.Name):
            return self.read(scope, expr.id)
        if isinstance(expr, ast.Attribute) and isinstance(expr.value, ast.Name):
            owner = self.read(scope, expr.value.id)
            if owner.kind == "module":
                return self.export(owner.identity, expr.attr, owner.origin)
        raise _Decline("unsupported_callable_expression", site, unsupported=True)

    def establish(self):
        indexed = self.indexed(self.span.file)
        self.observed = indexed.observe(self.span)
        scope = self.observed.scope
        if scope is None or self.observed.route is None:
            raise _Decline(self.observed.limitation or "lexical_facts_unavailable")
        if len(self.index.functions) > _MAX_PROJECT_SYMBOLS:
            raise _Decline("resource_exhaustion", detail="project symbol limit")
        if self.observed.name:
            candidates = self.index.find_candidates(self.observed.name, language="python")
            if len(candidates) > _MAX_CANDIDATES:
                raise _Decline("resource_exhaustion", detail="candidate limit")
            self.discovered = tuple(item.symbol_id for item in candidates)
        if scope.identity.kind == "class":
            raise _Decline("unsupported_class_execution", self.span, unsupported=True)
        if len(self.invocation.anchors) > _MAX_FRAMES:
            raise _Decline("resource_exhaustion", detail="frame limit")
        if (self.invocation.entry not in ("fresh_module", "abstract_module", "unknown_invocation", "direct_frame")
                or (self.invocation.entry == "direct_frame") != bool(self.invocation.anchors)):
            raise _Decline("unknown_invocation", detail="incompatible entry and frame anchors")
        for anchor in self.invocation.anchors:
            if anchor not in self.indexed(anchor.file).sites:
                raise _Decline("unknown_invocation", anchor, "anchor is not an indexed call")
        if self.observed.route == "local" and self.observed.name in scope.parameters:
            raise _Decline("unknown_parameter")
        if self.invocation.entry == "unknown_invocation":
            raise _Decline("unknown_enclosing_value" if self.observed.route == "enclosing" else "unknown_invocation")
        env = self.environment.imports
        if (not self.environment.ordinary_builtins or not env.ordinary_single_root
                or env.root != str(self.modules.root)
                or env.python_version != sys.version_info[:2] or env.requester_entry != "fresh_top_level"
                or Path(self.span.file).parent != self.modules.root):
            raise _Decline("unestablished_environment")
        self.environment_established = self.invocation.entry != "abstract_module"
        frame = indexed.module
        body = indexed.tree.body
        self.states[frame] = {}
        for anchor in self.invocation.anchors:
            call = self.prefix(frame, body, anchor)
            value = self.callable(frame, call)
            if value.kind != "function" or call.args or call.keywords:
                raise _Decline("unknown_invocation", anchor, "only direct zero-argument frames are verified")
            declaration = value.identity
            if (declaration.scope.source.file != self.span.file or declaration.owner not in self.states
                    or declaration.scope in self.states):
                raise _Decline("unknown_invocation", anchor, "foreign, escaping or reentrant frame")
            node = indexed.definitions[declaration.scope]
            child = indexed.scopes[declaration.scope]
            if child.parameters:
                raise _Decline("unknown_invocation", anchor, "callee requires a parameter model")
            frame, body = declaration.scope, node.body
            self.states[frame] = {}
            self.verified_frames.append((anchor, frame))
        if scope.identity != frame:
            raise _Decline("unknown_invocation", detail="anchors did not establish the operation's frame")
        target = self.callable(frame, self.prefix(frame, body, self.span))
        if self.invocation.entry == "abstract_module":
            raise _Decline("unknown_invocation", detail="abstract module entry does not establish a reaching value")
        return target

    def result(self):
        indexing_complete = False
        try:
            target = self.establish()
            indexing_complete = True
            if target.kind in ("function", "builtin"):
                decision, reason, identity = "justified", None, target.identity
            elif target.kind == "absent":
                decision, reason, identity = "unbound", (
                    "unbound_local" if self.observed.route == "local" else "unbound_name"), None
            else:
                raise _Decline("unknown_callable_value", target.origin, target.kind)
            detail, origin = None, target.origin
        except _Decline as error:
            decision, reason, identity = error.decision, error.reason, None
            detail, origin = error.detail, error.origin
            indexing_complete = self.context_files <= self.valid_files and self.observed.scope is not None
        return CallEvidence(decision, reason, self.observed, self.environment, self.invocation,
                            identity, self.discovered, (identity,) if identity else (),
                            tuple(sorted(self.context_files)), tuple(self.verified_frames), origin, detail,
                            tuple(self.imports), tuple(self.prefix_operations), indexing_complete,
                            self.environment_established)


def observe_call(context, index, files, span, environment, invocation):
    return _Evaluation(context, index, files, span, environment, invocation).result()
