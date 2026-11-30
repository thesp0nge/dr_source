# ADR 0006: Python semantic binding evidence

Status: Accepted

Acceptance establishes the architectural direction and correctness invariants.
Production implementation and consumer behavior changes require separate
authorization.

Scope: Architecture for the 0.174.0 development train. This proposal defines
no production API and authorizes no consumer behavior change. The current
release and checkout version is 0.173.0. The strategic milestone is 0.180.0.

## Context and decision

Collect Python-specific binding evidence alongside shared `Resolution` and
start in observation mode. Reuse declaration identities, indexing lifecycle
and existing observations. Keep the shared contract and Java/JavaScript
behavior stable. Revisit a common evidence representation when a second
frontend can demonstrate equivalent guarantees.

Today an indexed name, syntactically explicit import or existing
`RESOLVED` status can accompany a wrong edge. The audited engine selected the
first registered file in a module collision, mistook absent registration for
an external import, bound calls past lexical shadowing, and skipped simulation
when its local dictionary contained the name. The HTML and numeric sanitizer
cases show why security model consumers also need binding evidence. The
subprocess model checks completeness, but its undifferentiated project-wide
veto rejected 19 of 45 files in the audit. [Mission 01 investigation](../python-semantic-resolution-investigation.md)

### Alternatives

| Option | Trade-off |
| --- | --- |
| Keep independent heuristics per consumer | Small immediate patches. Repeats lexical and mutation checks, gives consumers divergent identity guarantees, and leaves no shared prerequisite for summaries. |
| Add a private Python evidence layer | One owner for Python binding facts, measurable shadow rollout and minimal shared-contract churn. Two outcomes coexist during migration, so observations must label the legacy and semantic results separately. Chosen. |
| Extend shared Resolution with proof and coverage | One common surface, but current frontends cannot supply equivalent evidence and old resolved results could be mistaken for proofs. Reconsider after another frontend establishes an equivalent bounded model. |

## Proposed values and invariants

Names below are illustrative. Use frozen, typed values with immutable
members, compatible with Python 3.9. Keep parser objects and mutable indexes
out of evidence payloads.

| Value | Proposed fields and meaning |
| --- | --- |
| Source and scope identity | Scan snapshot identity, normalized project-relative source unit, span with existing one-based lines and zero-based UTF-8 byte columns. A scope has kind and a lexical parent plus its declaration span. Resolution also records the lookup environment, which can skip an enclosing class scope. |
| Declaration reference | Reuse `SymbolId` for registered project declarations. Carry category and optional owning declaration or scope. Additional Python declarations use the same source locator semantics with an explicit Python declaration kind and owner until the shared index owns them. No duplicate copies of registered bodies. |
| Module identity | Qualified name, import-environment identity, provider root and source unit for a project provider, and module/package kind. A name can map to multiple providers. A package and a file with the same import name remain distinct. |
| Target identity | Tagged alternatives for project function, class or owned method, Python builtin, canonical standard-library callable and explicit external callable reference. External identities carry qualified module/member and environment assumptions, with provider status when known. Unknown objects have no fabricated identifier. |
| Evidence record | Call span, lexical scope, semantic context key, sorted candidate tuple, optional legacy selection and origin, semantic decision, independent legacy claim assessment, provenance and coverage. Candidates record how they were discovered. Provenance includes owner, relevant imports and binding/write spans, order, mutation checks and environment assumptions. |
| Coverage | Relevant selected/indexed units, registration and sealed-index state, import-environment assumptions, unsupported constructs, and exhausted budgets. Record independent execution issues with a source unit and stage where available. |

The semantic decision has five variants and is meaningful even when no
legacy selection exists:

- **Justified(target)** establishes a unique modeled identity under the stated
  snapshot, scope, order, coverage and environmental assumptions. A known
  external reference can identify the import path without proving its runtime
  provider, callable identity, or body. In that case preserve the reference
  in provenance and report uncertainty.
- **Ambiguous(candidates)** records competing supported alternatives that
  available evidence cannot distinguish. A list of same-name declarations
  without a binding relationship is candidate discovery, not ambiguity about
  an active binding.
- **Unsupported(reason)** records an identified feature outside the model.
  **Unknown(reason)** covers missing evidence, including an incomplete index,
  uncertain reaching definition, unknown effects or budget exhaustion. A
  failed execution can explain missing evidence and is separately counted.
- **Unbound(reason)** requires affirmative lexical or ordering evidence, such
  as reading a known local before its first binding.

Assess any legacy claim separately. If both a wrong target and a faulty
binding basis are established, report the stronger target assessment and
retain the faulty basis in provenance.

| Assessment | Required evidence |
| --- | --- |
| Confirmed | An independently justified binding establishes the same target in the same context. An unsupported name-based guess does not confirm itself. |
| Target contradicted | Affirmative evidence rules out the claimed target. A justified different target or proven unbound result contradicts a claimed active callable. A replacement target need not be known. |
| Binding basis invalidated | Affirmative evidence rules out the reasoning used to select the target, while the target itself remains possible. |
| Undetermined | Available evidence neither confirms the claim nor establishes a defect in its target or binding basis. Missing evidence alone does not contradict a target. |
| Not applicable | There is no legacy claim to assess. |

A singleton candidate never implies a justified target. A direct syntactic
import is provenance and does not establish the active binding. Preserve
proof strength, coverage and diagnostic origin as separate dimensions. A
justified result is relative to its documented model and relevant coverage,
including any ruled-out alternatives. It carries no universal guarantee under
arbitrary Python runtime mutation or import hooks.

A failed provider registration yields incomplete evidence even when another
candidate survives. A proven local definition named `int` contradicts a
builtin claim. For `import html` followed by
`def transform(html, value): return html.escape(value)`, the parameter
invalidates the global-import lookup basis. Without invocation evidence,
the semantic decision is **Unknown** and the assessment is **Binding basis
invalidated**. The parameter could still contain the standard-library module.

## Module identity and imports

The scan root identifies the selected files. The import root defines module
names and precedence and must be an explicit analysis assumption. An ordinary
single-root project can use the scan root as its declared import root for the
initial model. Decline proof when root mapping is unclear. No imports are
executed to gather evidence.

| Feature | Initial boundary |
| --- | --- |
| Ordinary modules and packages | Enumerate files under the declared root. Require ordinary package ancestors with initializers. Track indexed providers independently from selected-file inventory. An unindexed selected provider is incomplete. |
| Collisions and duplicate providers | Preserve all providers in deterministic order. Decline a unique target until a documented import precedence model and complete relevant provider evidence justify one. Registration order has no semantic meaning. |
| Explicit external imports | Retain the explicit reference. Failure to locate an indexed project provider alone does not establish external identity. A standard-library identity requires the configured environment, relevant shadowing exclusions and binding/mutation checks. Third-party behavior remains unknown absent an independent model. |
| Absolute imports | M03 supports simple module imports and direct member imports, including absolute dotted module paths in `from pkg.module import member` for provider/member evidence when package initialization and direct member export are supported. |
| Dotted module imports | M03 records the full path and syntactically introduced name. From M04 onward, prove `pkg.module.member` only with supported package initialization, member installation and stable attribute lookup. Otherwise record unsupported or unknown as appropriate. |
| Aliases | M03 records original and local names. M04 may justify the active alias with lexical and order facts. |
| Relative imports | Record level and package context. Defer proof until package anchor and import environment are established. No bare-name fallback as semantic evidence. |
| Initializers and re-exports | Apply the initialization subset below. Decline re-exports, star imports, namespace packages, import cycles, custom hooks and dynamic imports. |

Keep an explicit import constraint even when unavailable or unsupported. An
unrelated indexed declaration cannot satisfy it. Completeness of selected
Python files under a stable snapshot excludes neither unselected providers nor
runtime search-path changes. Import precedence assumptions must therefore be
visible to consumers independently of the current-scan ledger.

### Initial module initialization subset

Prove an exported declaration only when the supported initialization leaves
its name bound to that declaration. An empty project module or package
initializer, or one containing only a module docstring and direct
ordinary function definitions, qualifies for inspection. Functions must
have unique names in the body, no decorators, no default arguments and
no annotations, regardless of annotation evaluation mode. Their bodies
are deferred at import time. Decline special module hooks such as
`__getattr__`, even if written as ordinary functions. An empty provider
establishes no callable export. Apply the subset to every relevant package
initializer as well as the provider.

Decline proofs for class definitions and class-body effects, decorators,
defaults (including literal defaults in this first subset), annotations,
repeated declarations, module-level assignments, dynamic attributes,
re-exports, imports within a provider or initializer, import cycles, and
mutation of module attributes. Imports in an importing caller are a separate
binding problem. A nested absolute provider path requires supported
initializers and modeled ordinary loader behavior, including child attachment
when member access depends on it. Later writes can invalidate a proof that
held at initialization. Use **Unsupported** for a recognized excluded
construct and **Unknown** when required facts are missing or effects remain
uncertain. No general execution or effect analysis is authorized.

Project-provider proofs assume an explicit import root, Python semantics and
ordinary loader behavior, with relevant precedence and module-cache state
established under the configured environment. A canonical external or stdlib
identity additionally needs an explicit provider assumption tied to the target
Python environment, with relevant search-path shadowing, import hooks,
`sys.modules` substitution, and observable rebinding or mutation excluded.
Decline identity proof when those assumptions or facts are unavailable. The
selected-file indexing ledger supplies no runtime import-environment proof.

## Lexical binding and execution order

Collect whole-block binding facts before resolving uses. In function and
nested function scopes, parameters and declarations introduce bindings.
Recognize all syntax that can make a name local, including assignments,
imports, and definitions after a use. For unsupported writes, preserve
their effect on classification and decline reaching-definition proof where
needed. Record `global` and `nonlocal` declarations and the resulting lookup
scope. Function bodies skip class namespaces for ordinary enclosing-name
lookup. Class body lookup and closure captures need their own scope facts.
The first implementation can classify them while declining uncertain values.

Resolve reaching definitions only for supported straight-line regions with
known entry state and no intervening relevant effects. At module level a
later import or definition does not rewrite an earlier call. Repeated definitions
are separate declarations. A function can look up a global long after its
definition, so the textual position of the body alone never establishes the
runtime global value. Use proven invocation context or stable global evidence,
otherwise record unknown. Parameters and closures need supplied context to
justify values. An uninitialized local in a supported region is unbound.
Branches, loops, exceptions and conditional assignments or imports can require
reaching-definition joins. Defer arbitrary control flow to 0.175.0 and decline
proof in 0.174.0 whenever it is needed.

## Receiver ownership

The initial candidate subset is a fresh instance of a justified local class
with no explicit bases or metaclass, no decorators, no custom construction
or attribute hooks, and a directly defined undecorated instance method. Require
a supported straight-line allocation that dominates lookup, no receiver
reassignment unless the new reaching allocation is proven, and no escape
or alias with untracked effects. Establish that class creation and intervening
operations cannot replace the class, method or instance attribute in the bounded
model. Mere `obj = Class()` syntax provides none of these guarantees by itself.

Decline for inheritance, custom descriptors beyond ordinary function binding,
decorated definitions, custom constructors or metaclasses, attribute
interception, monkey patching, unknown intervening calls and unresolved escape,
alias or mutation effects. Class bodies with unsupported effects decline proof.
Separate lookup of the callable from argument evaluation. In
`obj.run(mutate(obj))` the receiver and method are selected before evaluating
arguments. Later mutation does not retroactively change the selected bound
method, but can affect body execution and downstream safety. Preserve argument
evaluation and decline any consumer proof whose state depends on unknown
argument effects. Returning an identity makes no claim about the return
value or side effects. M05 is conditional on independently tested mutation
and lexical facts.

## Consumer migration and safety

Begin with separate observations. Compare legacy edges and findings against
independent ground truth before switching a consumer. For unknown binding,
legacy fallback may remain temporarily, retaining false positives and false
negatives with no soundness guarantee. Record target contradictions and
invalidated binding bases separately in observation mode. Measure the effects of correcting each. An invalidated basis
requires independent evidence before reuse, and does not rule out the target. Then migrate the affected supported
cases with paired security tests. Never represent a disproven target as a
valid semantic binding, and avoid blanket removal of legacy behavior.

| Consumer | Eventual boundary |
| --- | --- |
| Local and cross-file simulation | Simulate justified bodies under supported parameter mapping and bounded recursion. Keep callee and argument findings observable even when another model affects the returned value. No summary in this train. |
| Sources and sinks | Consult binding evidence where the model depends on identity. Preserve explicit policies for syntactic matches during migration. Measure changes to both true flows and fabricated edges. |
| Sanitizers | Prioritize a proven local shadow of builtin `int` and controls for the actual builtin. Clearing taint requires an independent category-specific model and the relevant argument and result constraints. |
| HTML transformation | Require justified stdlib identity before attributing a modeled transformation when migrated. Parameter shadowing invalidates the import basis. Ruling out stdlib identity requires additional evidence. HTML escaping remains outside SQL sanitization. |
| Subprocess | Require callable and import-environment evidence, current-scan indexing completeness and category-specific invocation semantics before suppression. Preserve the approved executable, argument and shell boundaries. |
| Future summaries | Use justified identities and context to select or instantiate summaries under ADR 0005. Identity does not establish returned-value dependencies, purity or safe execution. |

Unknown or incomplete evidence cannot authorize new suppression or taint
clearing. A justified identity alone establishes neither sanitization, safe
execution, nor return semantics. Any suppression needs independent semantics
for the vulnerability category and operation. Evaluation of arguments and
existing callee findings must remain observable.

## Diagnostics and determinism

Keep existing `ResolutionDiagnostic`, `ResolutionOrigin` and `ScanResult`
contracts. The legacy denominator counts recorded project-resolution attempts
deduplicated by source span, language and call spelling. It does not count
all Python calls. Preserve its payload and denominator through observation
mode. Do not emit semantic variants into the conflicting same-span slots.

Use a separate private observation stream keyed by snapshot, call site,
scope and relevant semantic context. Deduplicate equivalent observations
within that key. If one site has distinct invocation contexts, preserve
them and report site and context denominators separately. Evolve public
reporting in separately approved work. Normalize paths and sort candidate
sets by tagged identity, provider, normalized path, declaration span and owner.
Record unknown proof reasons independently of parse/index/analysis failures.
Existing origins describe how the legacy attempt was reached, independent of
semantic strength.

## Lifecycle and resource limits

The Python frontend owns facts for one fresh scan alongside
`PythonProjectContext`. Reuse `ProjectIndex` for its registered declarations
and the Mission 05.2 expected, registered and successful indexing ledger,
sealed before analysis. Preserve the final acknowledgment after symbol
registration. A missing or failed registration is incomplete even when
earlier partial facts exist. Do not infer runtime environment completeness
or enable Scanner reuse from that equality.

Cache context-independent declarations, provider candidates and scope facts
once per normalized source identity and snapshot. Cache optional contextual
decisions by site, scope, supported reaching-binding/effect context,
import-environment assumptions and applicable budget/model configuration.
Use value keys with deterministic provenance, never AST object identity.
Cache only after relevant facts and coverage are stable. If the source,
root, facts or assumptions change or cannot be verified for the current
snapshot, invalidate affected decisions or decline proof and start a fresh
scan. No persistent cross-scan cache. Use deterministic limits for traversal,
contexts, candidate expansion, import depth and recursion, and record
exhaustion as incomplete proof with a distinct reason.

## Semantic characterization corpus

Use static fixtures separate from the 24-case vulnerability corpus. Establish
independent ground truth before changing each resolver feature. For each row
record source and call span, semantic invocation context, declaration kind,
identity and owner, import and runtime assumptions, expected target or
unbound/ambiguous/unknown status, exact competing candidate set where known,
and the capability boundary in force. Record legacy origin, candidates,
selected target and findings as observations. Label expected legacy assessments
separately from semantic outcomes, including invalidated basis with unknown
target, missing evidence, and no legacy claim. A new capability may change
the expected proof boundary without rewriting semantic ground truth.

Report justified target coverage among independently labeled positive
contexts, exact-target accuracy among justified claims, incorrect justified
claims, wrong legacy selections, and invalidated legacy bases as separate counts, exact ambiguous-set
accuracy, counts of unsupported and incomplete decisions by reason, and
execution failures. Count no-claim positive rows against coverage. Separately
report site and context counts where relevant. Require zero wrong justified
targets in the supported matrix and positive coverage on every declared
must-justify control for the feature. Require exact ambiguous sets, no
evidence-dependent suppression on incomplete controls, and zero unexpected
execution failures. Require exact assessments on controls distinguishing wrong
targets from invalidated bases and missing evidence. Report provider/member
and call-site coverage separately. Declining every claim fails the positive
controls for the capability entering each mission.

## Implementation and acceptance sequence

1. **M03, module and import facts.** Make the corpus runner and first
   collision, import and incomplete-index cases executable before resolver
   changes. Collect provider sets and explicit constraints in the Python
   project context using existing indexing. M03 reports provider/member
   evidence only and performs no call-site binding check. Require exact
   provider and exported declaration for a direct-import control using a
   provider in the initialization subset, such as `def render(value): return value`.
   Require deterministic provider sets for collisions. Include intervening assignment,
   import after use, unsupported effect, failed provider registration, and a
   uniquely named unrelated declaration in the corpus. None may produce an
   M03 call-site claim. The first three can have valid provider/member facts
   without an active binding. Failed registration must remain incomplete and
   an unrelated singleton cannot satisfy the import constraint. Keep legacy
   behavior and audit unchanged while observing.
2. **M04, lexical binding.** Extend the corpus before changing binding
   decisions. Require a justified target for a supported module-level direct
   import followed by a direct call, with a proven active reaching binding
   and no intervening relevant effect. An intervening assignment must exclude
   the original target when the write is proven to change it. An
   import after use supplies no earlier binding. An unsupported intervening
   effect prevents proof, as do incomplete provider facts and unrelated
   singleton candidates. Separately test target contradiction, basis
   invalidation and missing evidence. Add alias, repeated definition/import,
   before/after rebind, shadowing, unbound-local, closure and global controls.
   Exercise local table bypass and shadowed `int` in observation mode.
   Decline values for unsupported captured state or runtime order.
3. **M05, receiver ownership.** Proceed only if M04 can supply stable
   allocation, ownership, order and mutation facts. Extend Python declaration
   facts with owners and add positive local receiver and paired same-name,
   reassignment, escape, mutation, decorator and inheritance controls before
   implementation. Require exact owned methods under supported assumptions
   and zero unjustified method claims. Defer if the evidence is inadequate.
4. **M06, staged consumer integration.** Adapt Python call simulation and
   security model users individually after comparing shadow observations.
   Prioritize confirmed wrong targets and leaf-name sanitizer defects. Use
   paired genuine and shadowed builtin/HTML controls, and assert that original
   argument/callee findings and sink locations survive. Refine subprocess veto
   scope only with positive evidence that an operation cannot alter the
   relevant identity, paired relevant-mutation and ordinary-operation
   controls, and the full incomplete-index matrix. Retain completeness and
   unknown fallback. Wrong-edge and sanitizer fixes may change both FP and FN
   counts. Explain all finding or diagnostic deltas and investigate every
   detection regression before acceptance.
5. **M07, validation and release preparation.** Rerun the semantic corpus,
   full suite, legacy audit and 24-case gate against the Mission 05.2 reference.
   Review individual diagnostic and finding changes, deterministic repeats,
   coverage and wrong-target counts, including unsupported and failed cases.
   Prepare release documentation only after separate approval.

Arbitrary control-flow joins remain planned for 0.175.0. Return summaries and
constant-return suppression remain in the 0.176.0 interprocedural milestone
under [ADR 0005](0005-return-value-semantics.md). The 0.174.0 design can
identify a method without deciding its return value. In particular, resolving
the constant-return wrapper from ADR 0005 cannot by itself remove its finding.

## Counterexample review and open boundaries

Provider alternatives and explicit import constraints address collision order
and missing/external-provider fallback. Whole-block classification and
reaching bindings address later local assignment, repeated imports and
straight-line rebinding. They can block an incorrect global import match
without knowing the actual parameter or closure value. Re-export and relative
import cases may remain unresolved. The local simulation bypass needs a
consumer migration even when the correct local declaration is justified.
The `int` and HTML findings also need consumer migration and independent models.
Receiver cases with unsupported effects, conditional imports and unknown
third-party providers can remain unknown. Subprocess applicability depends on
how reliably the frontend can exclude relevant cross-module mutation, and
the current veto remains while that evidence is missing.

Review the configured import-root source, whether the initialization subset covers enough
ordinary packages, whether the first receiver subset is practical, and the
observation format before freezing an implementation interface. Keep the
existing resolution and detached scan-result boundaries.
[ADR 0001](0001-project-index-symbol-identity.md) ·
[ADR 0002](0002-structured-call-resolution.md) ·
[ADR 0003](0003-structured-scan-diagnostics.md) ·
[ADR 0004](0004-scan-result.md)
