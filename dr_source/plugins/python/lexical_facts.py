"""Scan-local Python name classes and source-ordered operations."""

import ast
import builtins
import sys
from dataclasses import dataclass, field, replace
from typing import Dict, FrozenSet, Literal, Optional, Tuple

from dr_source.core.project_index import SymbolId

from .binding_evidence import SourceFacts, SourceSpan, _snapshot_issue

ScopeKind = Literal["module", "function", "class", "lambda", "comprehension", "annotation"]
Route = Literal["module", "local", "enclosing", "class", "global"]
_MAX_NODES = 20000
_MAX_DEPTH = 128
_FLOW = {
    "If": "conditional", "While": "loop", "Try": "exception_flow",
    "TryStar": "exception_flow", "Match": "conditional",
    "IfExp": "conditional", "BoolOp": "conditional",
}
_EFFECT = {
    "Call": "call", "Attribute": "attribute_access", "Subscript": "subscript_access",
    "Await": "suspension", "Yield": "suspension", "YieldFrom": "suspension",
    "BinOp": "operator", "UnaryOp": "operator", "Compare": "operator",
    "Raise": "raise", "FormattedValue": "format",
}


@dataclass(frozen=True)
class SourceIdentity:
    file: str
    sha256: str


@dataclass(frozen=True)
class ScopeId:
    source: SourceIdentity
    kind: ScopeKind
    span: SourceSpan


@dataclass(frozen=True)
class Declaration:
    owner: ScopeId
    scope: ScopeId
    name: str
    kind: str
    symbol: Optional[SymbolId]


@dataclass(frozen=True)
class Operation:
    kind: str
    span: SourceSpan
    statement: SourceSpan
    name: Optional[str] = None
    detail: Optional[str] = None
    value: Optional[SourceSpan] = None
    binding_scope: Optional[ScopeId] = None
    evaluation_scope: Optional[ScopeId] = None


@dataclass(frozen=True)
class ScopeFacts:
    identity: ScopeId
    parent: Optional[ScopeId]
    lookup_parent: Optional[ScopeId]
    names: FrozenSet[str]
    parameters: FrozenSet[str]
    globals: FrozenSet[str]
    nonlocals: FrozenSet[str]
    declarations: Tuple[Declaration, ...]
    operations: Tuple[Operation, ...]
    limitations: Tuple[str, ...]
    lookup_limitation: Optional[str]
    contains_suspension: bool


@dataclass(frozen=True)
class LexicalObservation:
    scope: Optional[ScopeFacts] = None
    route: Optional[Route] = None
    name: Optional[str] = None
    binding_scope: Optional[ScopeId] = None
    builtin_fallback: bool = False
    builtin_spelling: bool = False
    limitation: Optional[str] = None
    class_namespace_first: bool = False


@dataclass
class _Block:
    identity: ScopeId
    parent: Optional["_Block"]
    lookup_parent: Optional["_Block"]
    names: set[str] = field(default_factory=set)
    parameters: set[str] = field(default_factory=set)
    globals: set[str] = field(default_factory=set)
    nonlocals: set[str] = field(default_factory=set)
    declarations: list[Declaration] = field(default_factory=list)
    operations: list[Operation] = field(default_factory=list)
    limitations: set[str] = field(default_factory=set)
    lookup_limitation: Optional[str] = None
    annotation_owner: Optional["_Block"] = None
    contains_suspension: bool = False

    def destination(self, name: str, module: ScopeId) -> Optional[ScopeId]:
        if name in self.globals:
            return module
        if name not in self.nonlocals:
            return self.identity
        block = self
        parent = block.lookup_parent
        while parent is not None and parent.identity.kind != "module":
            if block.lookup_limitation or parent.limitations or name in parent.globals:
                return None
            if name in parent.names and name not in parent.nonlocals:
                return parent.identity
            block = parent
            parent = block.lookup_parent
        return None

    def freeze(self, module: ScopeId) -> ScopeFacts:
        operations = (replace(op, binding_scope=self.destination(op.name, module))
                      if op.name is not None else op for op in self.operations)
        return ScopeFacts(self.identity, self.parent.identity if self.parent else None,
                          self.lookup_parent.identity if self.lookup_parent else None,
                          frozenset(self.names), frozenset(self.parameters),
                          frozenset(self.globals), frozenset(self.nonlocals),
                          tuple(self.declarations),
                          tuple(sorted(operations, key=lambda op: (op.span.line, op.span.column,
                                                                        op.span.end_line, op.span.end_column))),
                          tuple(sorted(self.limitations)), self.lookup_limitation, self.contains_suspension)


class _BudgetExceeded(Exception):
    pass


class _Collector:
    def __init__(self, source: SourceIdentity, tree: ast.Module):
        self.source = source
        self.tree = tree
        self.definitions: Dict[ScopeId, ast.AST] = {}
        self.blocks: list[_Block] = []
        self.sites: dict[SourceSpan, Tuple[ScopeId, Optional[str]]] = {}
        self.visits = self.depth = 0
        self.indexed_functions = {
            node for node in tree.body if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        }
        self.postponed = sys.version_info >= (3, 14) or any(
            isinstance(node, ast.ImportFrom) and node.module == "__future__"
            and any(alias.name == "annotations" for alias in node.names) for node in tree.body)
        end = self.span(tree.body[-1]) if tree.body else SourceSpan(source.file, 1, 0, 1, 0)
        self.module = self.block("module", SourceSpan(source.file, 1, 0, end.end_line, end.end_column), None)

    def span(self, node: ast.AST) -> SourceSpan:
        return SourceSpan(self.source.file, node.lineno, node.col_offset, node.end_lineno, node.end_col_offset)

    def block(self, kind: ScopeKind, span: SourceSpan, parent: Optional[_Block]) -> _Block:
        lookup = parent
        limitation = None
        while lookup is not None and lookup.identity.kind == "class":
            if "unsupported_type_parameter_scope" in lookup.limitations:
                limitation = "unsupported_type_parameter_scope"
            lookup = lookup.parent
        block = _Block(ScopeId(self.source, kind, span), parent, lookup, lookup_limitation=limitation)
        self.blocks.append(block)
        return block

    def operation(self, block, kind, node, stmt, name=None, detail=None, value=None, *, evaluation=None):
        block.operations.append(Operation(kind, self.span(node), stmt, name, detail,
                                          self.span(value) if value is not None else None,
                                          evaluation_scope=(evaluation or block).identity))

    def bind(self, block, kind, node, stmt, name, detail=None, value=None, *, evaluation=None):
        block.names.add(name)
        self.operation(block, kind, node, stmt, name, detail, value, evaluation=evaluation)
        self.mark_private(block, name)

    @staticmethod
    def mark_private(block, name):
        if name.startswith("__") and not name.endswith("__"):
            owner = block
            while owner:
                if owner.identity.kind == "class":
                    block.limitations.add("private_name_mangling")
                    break
                owner = owner.parent

    def target(self, node, block, stmt, kind, value=None):
        self.visits += 1
        if self.visits > _MAX_NODES:
            raise _BudgetExceeded
        if isinstance(node, ast.Name):
            alias = value.id if kind == "assignment" and isinstance(value, ast.Name) else None
            self.bind(block, "alias_assignment" if alias else kind, node, stmt, node.id, alias, value)
        elif isinstance(node, (ast.Tuple, ast.List)):
            for child in node.elts:
                self.target(child, block, stmt, kind if kind == "delete" else f"{kind}_destructure")
        elif isinstance(node, ast.Starred):
            self.target(node.value, block, stmt, kind)
        else:
            self.operation(block, "namespace_or_attribute_write", node, stmt)
            self.visit(node, block, stmt)

    def annotation(self, node, block, stmt, deferred, *, local_owner=None):
        if node is None:
            return
        self.operation(block, "annotation", node, stmt)
        if deferred:
            block = self.block("annotation", self.span(node), block)
            block.limitations.add("unsupported_annotation_scope")
            block.annotation_owner = local_owner
        self.visit(node, block, stmt)

    def arguments(self, args, block, enclosing, stmt):
        groups = (
            ("positional_only", args.posonlyargs), ("positional", args.args),
            ("keyword_only", args.kwonlyargs),
            ("variadic_positional", (args.vararg,) if args.vararg else ()),
            ("variadic_keyword", (args.kwarg,) if args.kwarg else ()),
        )
        for kind, parameters in groups:
            for parameter in parameters:
                block.parameters.add(parameter.arg)
                self.bind(block, "parameter", parameter, stmt, parameter.arg, kind)
                self.annotation(parameter.annotation, enclosing, stmt, self.postponed)
        for default in (*args.defaults, *args.kw_defaults):
            if default is not None:
                self.operation(enclosing, "definition_default", default, stmt)
                self.visit(default, enclosing, stmt)

    def declaration(self, node, enclosing, stmt):
        kind = "class" if isinstance(node, ast.ClassDef) else "function"
        block = self.block(kind, self.span(node), enclosing)
        self.definitions[block.identity] = node
        symbol = None
        if node in self.indexed_functions:
            symbol = SymbolId("python", self.source.file, node.name,
                              declaration_position=(node.lineno, node.col_offset))
        declaration_kind = kind
        if kind == "function":
            if enclosing.identity.kind == "class":
                declaration_kind = "method"
            if isinstance(node, ast.AsyncFunctionDef):
                declaration_kind = "async_" + declaration_kind
        enclosing.declarations.append(Declaration(
            enclosing.identity, block.identity, node.name, declaration_kind, symbol))
        self.bind(enclosing, f"{kind}_declaration", node, stmt, node.name)
        header = enclosing
        if getattr(node, "type_params", ()):
            header = self.block("annotation", self.span(node), enclosing)
            header.limitations.add("unsupported_type_parameter_scope")
            block.limitations.add("unsupported_type_parameter_scope")
            for param in node.type_params:
                self.visit(param, header, stmt)
        for decorator in node.decorator_list:
            self.operation(enclosing, "decorator_application", decorator, stmt)
            self.visit(decorator, enclosing, stmt)
        if kind == "class":
            self.operation(enclosing, "class_execution", node, stmt)
            for expression in (*node.bases, *node.keywords):
                self.visit(expression, header, stmt)
        else:
            self.arguments(node.args, block, header, stmt)
            self.annotation(node.returns, header, stmt, self.postponed)
        for statement in node.body:
            self.visit(statement, block, stmt)

    def comprehension(self, node, enclosing, stmt):
        self.operation(enclosing, "comprehension", node, stmt)
        block = self.block("comprehension", self.span(node), enclosing)
        for i, gen in enumerate(node.generators):
            self.visit(gen.iter, enclosing if i == 0 else block, stmt)
            self.operation(block, "loop", gen.target, stmt)
            self.target(gen.target, block, stmt, "comprehension_target")
            for condition in gen.ifs:
                self.visit(condition, block, stmt)
        elements = (node.key, node.value) if isinstance(node, ast.DictComp) else (node.elt,)
        for element in elements:
            self.visit(element, block, stmt)

    def visit(self, node, block, stmt):
        self.visits += 1
        self.depth += 1
        try:
            if self.visits > _MAX_NODES or self.depth > _MAX_DEPTH:
                raise _BudgetExceeded
            if isinstance(node, ast.stmt):
                stmt = self.span(node)
            self._visit(node, block, stmt)
        finally:
            self.depth -= 1

    def _visit(self, node, block, stmt):
        name = type(node).__name__
        if name in _FLOW:
            self.operation(block, _FLOW[name], node, stmt)
        if name in _EFFECT:
            effect = _EFFECT[name]
            self.operation(block, effect, node, stmt)
            if effect == "suspension":
                # Local annotations are unevaluated, but their direct
                # suspension syntax still affects the compiler's function
                # classification. Independent child scopes have no owner link.
                (block.annotation_owner or block).contains_suspension = True
        if isinstance(node, ast.Call):
            base = node.func
            while isinstance(base, ast.Attribute):
                base = base.value
            self.sites[self.span(node)] = (block.identity, base.id if isinstance(base, ast.Name) else None)
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            self.declaration(node, block, stmt)
            return
        if isinstance(node, ast.Lambda):
            child = self.block("lambda", self.span(node), block)
            self.arguments(node.args, child, block, stmt)
            self.visit(node.body, child, stmt)
            return
        if isinstance(node, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            self.comprehension(node, block, stmt)
            return
        if isinstance(node, (ast.Global, ast.Nonlocal)):
            group = block.globals if isinstance(node, ast.Global) else block.nonlocals
            group.update(node.names)
            for symbol in node.names:
                self.operation(block, name.lower(), node, stmt, symbol)
                self.mark_private(block, symbol)
            return
        if isinstance(node, (ast.Import, ast.ImportFrom)):
            for alias in node.names:
                if isinstance(node, ast.ImportFrom):
                    original = "." * node.level + (node.module or "") + ":" + alias.name
                else:
                    original = alias.name
                if alias.name == "*":
                    self.operation(block, "star_import", node, stmt, detail=original)
                else:
                    self.bind(block, "import", alias if hasattr(alias, "lineno") else node, stmt,
                              alias.asname or alias.name.split(".")[0], original)
            return
        if isinstance(node, ast.Assign):
            for target in node.targets:
                self.target(target, block, stmt, "assignment", node.value)
            self.visit(node.value, block, stmt)
            return
        if isinstance(node, ast.AnnAssign):
            self.target(node.target, block, stmt, "bare_annotation" if node.value is None else "annotated_write",
                        node.value)
            local = block.identity.kind in ("function", "lambda")
            self.annotation(node.annotation, block, stmt, self.postponed or local,
                            local_owner=block if local else None)
            if node.value is not None:
                self.visit(node.value, block, stmt)
            return
        if isinstance(node, ast.AugAssign):
            self.target(node.target, block, stmt, "augmented_write", node.value)
            self.visit(node.value, block, stmt)
            return
        if isinstance(node, ast.Delete):
            for target in node.targets:
                self.target(target, block, stmt, "delete")
            return
        if isinstance(node, ast.NamedExpr):
            owner = block
            while owner.identity.kind == "comprehension":
                owner = owner.parent
            if owner.annotation_owner is not None:
                # The compiler sees this binding syntax, but local annotations
                # do not execute or initialize the slot.
                self.bind(owner.annotation_owner, "annotation_classification", node.target, stmt,
                          node.target.id, evaluation=block)
            else:
                self.bind(owner, "named_expression_write", node.target, stmt, node.target.id,
                          value=node.value, evaluation=block)
            self.visit(node.value, block, stmt)
            return
        if isinstance(node, (ast.For, ast.AsyncFor)):
            self.operation(block, "loop", node, stmt)
            self.target(node.target, block, stmt, "loop_target")
            for child in (node.iter, *node.body, *node.orelse):
                self.visit(child, block, stmt)
            return
        if isinstance(node, (ast.With, ast.AsyncWith)):
            self.operation(block, "context_manager", node, stmt)
            for item in node.items:
                self.visit(item.context_expr, block, stmt)
                if item.optional_vars is not None:
                    self.target(item.optional_vars, block, stmt, "with_target")
            for child in node.body:
                self.visit(child, block, stmt)
            return
        if isinstance(node, ast.ExceptHandler) and node.name is not None:
            self.bind(block, "exception_target", node, stmt, node.name)
            self.operation(block, "exception_cleanup", node, stmt, node.name)
        if name in ("MatchAs", "MatchStar", "MatchMapping"):
            capture = getattr(node, "name", None) or getattr(node, "rest", None)
            if capture:
                self.bind(block, "pattern_capture", node, stmt, capture)
        if name == "TypeAlias":
            self.target(node.name, block, stmt, "type_alias")
            child = self.block("annotation", self.span(node), block)
            child.limitations.add("unsupported_annotation_scope")
            for param in node.type_params:
                self.visit(param, child, stmt)
            self.visit(node.value, child, stmt)
            return
        if isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
            block.limitations.add("unclassified_binding")
        for child in ast.iter_child_nodes(node):
            self.visit(child, block, stmt)


class _IndexedFile:
    def __init__(self, collector: _Collector):
        self.module = collector.module.identity
        self.tree = collector.tree
        self.definitions = collector.definitions
        self.scopes = {block.identity: block.freeze(self.module) for block in collector.blocks}
        self.sites = collector.sites

    def observe(self, span: SourceSpan) -> LexicalObservation:
        if span not in self.sites:
            return LexicalObservation(limitation="call_span_not_indexed")
        owner, name = self.sites[span]
        scope = self.scopes[owner]
        if scope.limitations or name is None or name == "__class__":
            reason = (scope.limitations[0] if scope.limitations else
                      "special_class_capture" if name == "__class__" else "unsupported_callable_expression")
            return LexicalObservation(scope=scope, name=name, limitation=reason)
        if name.startswith("__") and not name.endswith("__"):
            parent = scope.parent
            while parent is not None:
                if parent.kind == "class":
                    return LexicalObservation(scope=scope, name=name, limitation="private_name_mangling")
                parent = self.scopes[parent].parent
        if owner.kind == "module":
            return self.result(scope, "module", name, self.module)
        if name in scope.globals:
            return self.result(scope, "global", name, self.module)
        if name in scope.names and name not in scope.nonlocals:
            return self.result(scope, "class" if owner.kind == "class" else "local", name, owner)
        lookup = scope
        while True:
            if lookup.lookup_limitation:
                return LexicalObservation(scope=scope, name=name, limitation=lookup.lookup_limitation)
            parent = lookup.lookup_parent
            if parent is None or parent.kind == "module":
                break
            enclosing = self.scopes[parent]
            if enclosing.limitations:
                return LexicalObservation(scope=scope, name=name, limitation=enclosing.limitations[0])
            if name in enclosing.globals:
                break
            if name in enclosing.names and name not in enclosing.nonlocals:
                return self.result(scope, "enclosing", name, parent)
            lookup = enclosing
        if name in scope.nonlocals:
            return LexicalObservation(scope=scope, name=name, limitation="unverified_nonlocal_owner")
        if owner.kind == "class":
            return self.result(scope, "class", name, owner)
        return self.result(scope, "global", name, self.module)

    @staticmethod
    def result(scope, route, name, owner):
        fallback = route in ("module", "global", "class")
        return LexicalObservation(scope, route, name, owner, fallback, fallback and name in vars(builtins),
                                  class_namespace_first=(scope.identity.kind == "class" and route != "global"))


class LexicalEvidence:
    def __init__(self):
        self._files: Dict[str, _IndexedFile] = {}
        self._failures: Dict[str, str] = {}

    def register(self, file: str, source: SourceFacts, tree: ast.Module) -> None:
        self._files.pop(file, None)
        self._failures.pop(file, None)
        if source.invalid:
            return
        try:
            collector = _Collector(SourceIdentity(file, source.digest), tree)
            for stmt in tree.body:
                collector.visit(stmt, collector.module, collector.module.identity.span)
            self._files[file] = _IndexedFile(collector)
        except (_BudgetExceeded, RecursionError):
            # A lexical-only limit must not change the legacy indexing receipt.
            self._failures[file] = "lexical_resource_exhaustion"
        except (AttributeError, TypeError, ValueError):
            self._failures[file] = "unverified_ast_shape"

    def query(self, span: SourceSpan, completed: FrozenSet[str],
              source: Optional[SourceFacts]) -> LexicalObservation:
        if source is None or span.file not in completed:
            return LexicalObservation(limitation="incomplete_registration")
        problem = _snapshot_issue(span.file, source)
        if problem:
            return LexicalObservation(limitation=problem)
        indexed = self._files.get(span.file)
        if indexed is None:
            return LexicalObservation(limitation=self._failures.get(span.file, "lexical_facts_unavailable"))
        return indexed.observe(span)
