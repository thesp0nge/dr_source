# M04 lexical acceptance specification

Run the approved provider/member reference and the expanded lexical reference
from the repository root:

```sh
python -m benchmarks.semantic.runner
python -m benchmarks.semantic.runner --reference M04
```

The default command still uses the original 35-case manifest and digest. M04
uses [lexical manifest schema 1](lexical-manifest.json) as an extension, with a
separate digest that covers both manifests and all referenced source files.
It includes 24 provider/member cases and 44 call contexts at 43 distinct
project-qualified spans. Schema 2 scoring retains the existing proof coverage,
candidate-set, and independent execution receipt checks. A full M04 pass
requires the exact expanded population and all active labels, including 16
must-justify call contexts. A perfect result on the older population is
partial for M04.

## Review of the original deferred controls

The M04 review records the enclosing source scope, name lookup category,
invocation premise and call frame anchors where relevant. It keeps all
original runtime identity labels. The base manifest and historical acceptance
retain their original meaning.

| Case | Independent review |
| --- | --- |
| `aliased-call` | `run` is the local name established by the direct member import. No legacy target claim is required when the alias attempt is unsupported. |
| `direct-call` | An ordinary direct import supplies the exact module-level target at the first lookup. The agreeing legacy target can be confirmed by independent proof. |
| `import-after` | The module and ordinary builtins supply no active name at the call. A later import cannot retroactively bind it. A claimed active target is contradicted. |
| `later-local-write` | The direct wrapper frame reads a local before it is initialized. The whole-block assignment rules out the imported target even though the assignment is later. |
| `legacy-external-finding` | **M04-only clarification.** The explicit unavailable external provider invalidates the name-only inference. The actual object remains unknown and could coincide with the indexed peer. The intervening request call also has no proven effect summary. The assessment changes from target contradicted to binding basis invalidated. The companion legacy selection is undetermined. |
| `local-dispatch` | The module-level declaration is active. The observed legacy local-table bypass has no project-resolution target claim to assess. |
| `parameter-shadow` | A hypothetical invocation selects the parameter slot. Its value is unavailable and could still be the same object as the imported declaration. The global import basis is invalidated. |
| `same-line-calls` | The first span is the original justified control. The new `second-same-line` label addresses the second span and declines through the intervening call, even though the fixture body preserves the target. |
| `shadow-after` | The later import and assignment have no effect on the earlier lookup. |
| `shadow-before` | The direct alias assignment makes the peer declaration active. An independently justified different target contradicts the legacy selection. |
| `unsupported-effect` | The prior callable is assumed available and to return normally. Its effects are unknown, so the active binding is unknown and the old target is undetermined. |

The distinction is between a known incorrect target, a faulty basis for
selection, and missing evidence. A static body visit supplies no runtime
invocation by itself. A local assignment, import, definition, or deletion
later in a function can determine lexical classification earlier in that
function. An annotation without a value can mark a name local while leaving
the slot unbound. The ordering labels follow Python's whole-block and
statement semantics. [Python execution model](https://docs.python.org/3/reference/executionmodel.html#resolution-of-names)
· [Python assignment and deletion](https://docs.python.org/3/reference/simple_stmts.html)

## Mandatory controls and proof boundaries

| Area | Exact proof controls | Required declines or independent lexical facts |
| --- | --- | --- |
| Module order | `repeated-import`, `repeated-local`, `definition-then-import`, `import-then-definition`, `direct-callable-alias`, plus inherited positive module calls | `definition-after`, `import-after` are unbound. `second-same-line` and `unsupported-effect` decline across opaque calls. |
| Whole function block | No arbitrary reaching writes are required. | `later-local-write`, `late-local-import`, `late-local-def`, `late-destructure`, `late-augmented`, `late-delete`, `bare-local-annotation`, `late-loop-target`, `late-with-target`, `late-walrus`, and `deleted-local` must distinguish the local slot from the imported/global namespace and establish an unbound read. |
| Enclosing scopes | `global-rebind-before-invoke`, `global-import-after-def`, `nested-enclosing` under explicit direct-frame anchors | `nonlocal-unknown` classifies the enclosing lookup without a captured value. `method-skips-class` identifies global lookup without a method invocation. `class-body-lookup` describes a class-local lookup and declines class body execution. |
| Effects and control flow | — | `conditional-import`, `conditional-write`, `loop-write`, `exception-binding`, and `dynamic-namespace` must not justify a target. |
| Security-sensitive spelling | `local-int` identifies the project declaration. `builtin-int` requires a pristine root namespace and ordinary builtins. | `html-parameter` has an unknown local receiver. `legacy-external-finding` retains an unavailable external identity. `local-dispatch` separates a valid local declaration from the legacy bypass. |
| Site and invocation identity | The inherited `same-line-calls` first span is exact. | `second-same-line` labels the other span. `invocation-first` and `invocation-second` label the same wrapper site under different direct caller anchors. Both functions accept the supplied argument and return normally. The declared premises exclude relevant effects from external initialization, the data-source operation, and the first wrapper invocation. M04 still declines parameter value transfer. |

## Observation contract

Call queries carry a project-relative source span and query kind. The adapter
can supply declared import and entry assumptions and an optional context
consisting of an entry kind, ordered call spans and explicit premises. No
expected scope, lookup class, declaration, decision, or reason enters the
resolver request. No fixture is executed.

A lexical observation may report scope and lookup before call binding is
available. Full call acceptance additionally requires the exact context,
decision and reason, applicable proof coverage and compatible set, exact
identity for justified calls, and an independent legacy assessment where
labeled. Builtins have a tagged identity separate from project declaration
identity. A spelling match cannot discharge these checks. Scores separate
wrong exact identities, out-of-boundary proofs, unavailable or missing
evidence, and legacy assessment categories. Site and context denominators
are independent.

The real Scanner still supplies provider/member observations. Legacy
project-resolution attempts and bypasses preserve detector and invocation
stack data. A narrow wrapper around the actual sanitizer and HTML model
methods records returned matches at the exact span. These are syntactic
security-model observations, separate from ordinary legacy attempts and
semantic callable identity. Where no instrumented match was captured, the
security claim is unavailable. Repeated detector attempts and simulated
frames are observations, not independent site labels. The two context
cases each scan the same fixture in isolation and retain all observed stacks.

### Context-qualified legacy denominator

The M04 runner preserves all raw attempts from each isolated scan. A matching
attempt has the exact normalized project-relative call span and the same
ordered invocation anchors as its label. An explicit empty stack matches a
module context. A different valid site or a valid stack of the expected
length with different anchors is a **different context**. Missing, malformed,
or length-mismatched stacks are **unattributable**, as are observations for
labels with unknown invocation context. A label has **no applicable
observation** when none of its attempts match, even if raw attempts exist.

Correct, wrong, undetermined, and name-based counts use only selected targets
in applicable attempts. Repeated detector attempts count separately. The
attribution counters include matching attempts that selected no target.
The no-applicable counter counts lexical labels, independently of target
counts. Legacy provider/member attempt accounting and the M03.2 reference
retain their original rules.

M04.3 legacy assessments must refer to actual observed claims at the
applicable source and invocation context. A labeled expected assessment is
a scoring criterion and supplies no evidence that a legacy claim was made.
An unattributable attempt alone can neither confirm a binding nor establish
that the selected target was wrong.

## Proposed production sequence

**M04.2, lexical facts.** Collect immutable scope identities, lexical parents
and lookup environments from the existing parsed snapshot. Validate structural
scope anchors, function-local whole-block classification for every binding
syntax above, parameters, declaration identity, global/nonlocal directives,
class-body versus method lookup, ordered statements and write/effect facts.
Preserve separate declaration positions even for repeated names. Report
call values as unavailable while collecting these facts. Do not execute class
bodies, interpret arbitrary writes, or infer parameter or closure values.

**M04.3, call-site observations.** Promote only the specified direct imports,
aliases, ordinary function declarations, straight-line reaching assignments,
explicit root-level builtin lookup, and lexical unbound reads. For the direct
frame positives, require exact ordered invocation anchors and proof that the
reaching bindings hold at frame entry. Emit the two independent legacy
assessment dimensions. Keep parameter transfer, arbitrary closures, class
execution, receiver resolution, and calls across unknown effects outside the
subset. Every active boundary must return its labeled decline, and the 16
positives must justify exact identities for full acceptance.

Control-flow joins, exception paths and loop-carried values belong to the
0.175.0 work. If the proposed direct-frame positives cannot be established
within straight-line evidence, review that boundary with the architect before
changing labels. The external-provider legacy clarification is also recorded
for architect review before production implementation.

## Original M04.1 characterization

The unchanged engine at `e75991da0668610b1114edad5782b1f9a483a53a` completed
66 cases and recorded both declared injected indexing failures, with zero
unexpected execution errors. The 24 provider/member payloads matched the
approved M03.2.1 measurement. All 44 lexical contexts were unavailable, so
M04 acceptance failed. The original expanded reference digest was
`0fa765d2fc096df966738e848eb02c5a1d0bf0f4fb237d35044aca00b5b2b516`.
Two full runs yielded the same [report](baselines/mission-04.1-characterization.json),
SHA-256 `12b38beec9d6b76a65a800872cbfa29bb990bf716959063499f31e0f77813ba9`.

## M04.1.1 characterization

The revised reference digest is
`f53a97d79ea82b31fb7a7fea3e76111611ac265a1d75534797ccb8b98101002e`.
Two complete runs produced byte-identical [reports](baselines/mission-04.1.1-characterization.json),
SHA-256 `9d58fd90bef5429edd502e0d53592860b1a5462b2603610ea7cce82eb3ce106d`.
The original report remains byte-for-byte preserved. The fixture correction
changed no raw attempts, bypasses, diagnostics, findings, or production
provider/member evidence. The denominator correction reduced legacy wrong
selections from 323 to 114, correct selections from 361 to 342, and
undetermined selections from 190 to 171. The new report identifies 363
matching, 18 different, and 327 unattributable lexical attempts, with 24
lexical labels having no applicable observation. These counts describe the
same underlying observations under context-qualified scoring.

## M04.2 production lexical facts

The Python frontend collects lexical facts from the same parsed and
compiler-checked source snapshot as provider evidence. Scope identities use
the normalized file, source digest, kind, and complete declaration span.
Repeated names and same-line implicit scopes retain distinct identities.
The lexical parent is separate from the lookup parent. Declaration records
use the shared SymbolId for top-level functions registered by the project
index. Other declarations retain a Python-specific scope identity and an
exact owner identity, including repeated class or function owners.

The collector records parameters, whole-block name-binding syntax, explicit
global and nonlocal directives, declaration anchors, and source-ordered
operations. Operations distinguish declarations, import provenance, name
and alias assignment, destructuring, annotations without a value,
augmented writes, deletion, loop and context-manager targets, assignment
expressions, exception targets and cleanup, and supported pattern captures.
Writes through attributes or subscripts are effect facts and do not bind
the receiver name. The collector also records branch and loop spans,
potentially effectful expressions, and definition-time operations. A source
span orders syntax only. These observations do not establish which
operations ran or which value reached a lookup.

Function decorators and defaults are recorded in their definition-time
environment. Function bodies, class bodies, lambdas, and comprehensions
have separate scope identities. The first comprehension iterable uses the
enclosing environment. Its target belongs to the implicit comprehension
scope, while an assignment-expression target uses the enclosing
non-comprehension scope. Ordinary method lookup skips class namespaces
and may capture a binding in an enclosing function. Class-body lookup
retains a class-namespace-first flag where applicable. These routes make
no claims about actual captures, class execution, or invocation.

Deferred annotation and type-parameter scopes, special `__class__`
capture, and private-name mangling are conservatively limited. Newer AST
constructs are detected by the syntax the running interpreter supports;
an unverifiable source or ambiguous fact is reported as unavailable. The
production collector uses the already parsed AST, while focused tests use
`symtable` as an independent compiler name-classification oracle. Tests
compare selected named blocks whose association is clear. Production
never pairs compiler child tables with declarations by name or line,
which avoids ambiguity for repeated names and same-line lambdas.
Compiler classification establishes no runtime value.

The query requires the first sealed current-analysis context, completed
registration, and source bytes matching the indexed digest. Missing
registration, changed sources, and Scanner reuse cannot certify facts.
The lexical collector limits each source to 20,000 visited nodes and a
depth of 128, within the existing source-size budget. Lexical-only
exhaustion or an unsupported AST shape leaves legacy indexing
acknowledgment unchanged. The private span map locates each indexed call
without walking the AST at query time.

The M04 adapter queries that interface during the same Scanner execution
that records independent indexing receipts. It supplies the actual source
span and preserves the declared frame context for scoring. The report
explicitly marks that context unverified. It retains the production scope
identity, parent and lookup parent, structural route, and fallback
information alongside the schema 2 observation. Callable decisions stay
`unavailable`.

### Builtin lookup boundary

The full production run has 44 structural observations at 43 sites, with
43 exact scope-and-route matches, no incorrect classifications, and one
explicit projection boundary. For `builtin-int` the production route is
`module`, with builtin fallback and a known builtin spelling. This proves
neither module namespace absence at execution nor the identity of the
builtin object. The pinned `builtin` label is retained for M04.3. The
development report lists this control separately rather than promoting it
to an exact structural match. For architectural review, retain the
separate route and fallback dimensions when reporting future builtin
identity evidence.

The separate [M04.2 development measurement](baselines/mission-04.2-working-tree.json)
was reproduced byte-for-byte. It preserves all provider/member observations
and legacy context-qualified metrics. Full M04 remains unaccepted with
44 unavailable callable decisions and zero claimed invocation proofs.

On local CPython 3.9.6, the current tree had 47 eligible indexed files and
568 retained scopes: 309 functions, 83 comprehensions, 74 classes, 51
annotation scopes, 47 modules, and four lambdas. The 51 annotation scopes
carried an unsupported-annotation limitation. No file hit an extraction
budget. The retained-volume proxy was 12,740 operation records (2,974 with
binding-scope anchors), 383 declaration records, and 1,940 call-span entries.
For timing, both engines indexed the same 46 archived baseline files in
separate processes. The median of nine warm runs was 85.7 ms at the committed
baseline and 240.7 ms with lexical collection. The median of 300 warm queries
within sealed Scanner analysis, including snapshot revalidation, was 58.3 µs.
These local measurements describe indexing cost and applicability.

### M04.2.1 scope refinements

Local variable annotations can affect whole-block compiler classification even
though their annotation expressions are unevaluated. A walrus targeting the
enclosing local block now produces an `annotation_classification` record with
no value span. This record supplies no write or reaching value. A nested
lambda retains its own lexical bindings. Operation records retain their
evaluation-scope identity independently of the binding destination. In
particular, a walrus in a comprehension carries its implicit origin even
when it binds a name in an enclosing function. A source-ordered record from
an implicit or unsupported evaluation scope supplies no straight-line
execution proof.

Ordinary class namespace skipping preserves a limitation when the skipped
class has an unsupported generic type-parameter environment. A lookup
crossing that edge declines classification. Existing explicit or local
lookup facts remain separate from that edge. The implementation establishes
no generic type-parameter binding or runtime callable identity.

The separate [M04.2.1 development measurement](baselines/mission-04.2.1-working-tree.json)
was reproduced byte-for-byte with SHA-256
`c7ed089e7e3eee40c28db86bca7b37bd1d0661b8bde093901dd7973619235afb`.
Its case payloads match M04.2. The measurement label and engine digest
identify the refinement separately.

## M04.3 bounded call binding

The private call observer uses a query-local abstract state with distinct
project declarations, canonical builtin identity, module references, unknown
values, non-callable constants, and absent slots. Its immutable observations
carry source and scope anchors, required files, checked prefix operations,
import provenance, and proven frame edges. Raw candidate discovery remains
separate from compatible targets. No legacy selection feeds the interpreter.

The interpreter checks the actual indexed statement tree in source order.
It advances across a leading docstring, ordinary synchronous function
declarations, supported single imports, direct name copies and constant
assignments, plain deletions with known slots, bare local annotations,
`pass`, and lexical directives. Unsupported effects stop the prefix.
The queried callable is read before evaluating its arguments. The model
does not infer effects for an earlier call, including an earlier call on
the same line. Class execution, definition-time effects, generic
environments, asynchronous functions, generators, and control-flow joins
remain outside the proof subset.

A shared provider subquery checks directories, conflicts, source snapshots,
registration, and provider initialization. The historical import adapter
still checks its own requester prefix. For call binding, the interpreter
checks a fresh root entry and every earlier operation before applying the
provider subquery. It never advances past a failed or opaque import.
Package-member call proofs decline because submodule loading can replace
package attributes. Dotted module providers remain subject to ancestor
initialization checks. Only the explicit ordinary loader and builtin
environment are configured by the benchmark adapter. Free-form invocation
premises are retained as declarations and do not certify effects.

An invocation proof checks each exact anchor in its active frame and
requires an ordinary same-file function with a zero-argument call and no
parameters. Only active enclosing frames may supply captured bindings.
Reordered, stale, escaping, incompatible or reentrant frames decline.
Cross-file and parameter-carrying contexts may be reported unknown with
declared provenance. An unknown parameter yields no verified invocation
path. Source snapshots and completed registration are rechecked within
the first sealed analysis. The initial limits are 128 prefix steps, 128
state bindings, four frame anchors, 32 required files, 32 candidate
declarations and 4,096 project symbols, alongside the underlying lexical
and provider budgets.

For `builtin-int`, production retains module lookup and potential builtin
fallback. The exact builtin identity also needs absence of a shadowing
binding under the verified prefix and the declared ordinary builtins
assumption. The benchmark projects the resulting canonical identity into
its `builtin` label only after proof and retains the structural route
separately. This changes neither sanitizer matching nor any other consumer.

### M04 acceptance evidence

All 44 pinned call contexts produce the expected independent decision and
reason, with all 16 exact identities and all 13 unbound reads proved.
The full gate remains unaccepted on 12 legacy assessments:
`global-import-after-def`, `global-rebind-before-invoke`,
`bare-local-annotation`, `later-local-write`, `late-augmented`,
`late-delete`, `late-destructure`, `late-local-def`, `late-local-import`,
`late-loop-target`, `late-walrus`, and `late-with-target`.
Their selected legacy claims were observed only on static body visits.
None has the required ordered invocation anchors. The adapter reports
`no_applicable_invocation_claim` and leaves the assessment unset. It does
not attach the proved semantic frame to a legacy attempt. Review whether
a future reference should explicitly separate static legacy import claims
from invocation-qualified assessments. No pinned labels or expectations
were changed in this mission.

The adapter can independently invalidate the *basis* of a static explicit
import claim when a parameter owns the lexical name. For the unverified
external import, the name-only legacy fallback has an invalid basis.
Neither observation contradicts the actual unknown runtime object.
Concrete confirmations or contradictions compare only applicable
selected attempts with exact source and ordered frame attribution.

The separate [M04.3 development measurement](baselines/mission-04.3-working-tree.json)
was reproduced byte-for-byte, SHA-256
`3424a1678930eb11546465497a7d03b6f3f890e9bc2b3e55fb455114b9b7f3ef`.
All provider/member, legacy, independent harness, and finding payloads
matched the preceding reference. The recorded full gate remains FAIL
because of the missing applicable legacy frame claims.

On local CPython 3.9.6, nine warm indexing runs on the same 47 archived
sources had medians of 271.0 ms for M04.2.1 and 275.5 ms for this engine.
The earlier lexical indexing cost remains separate. The median of 300
queries in sealed Scanner analysis for a supported cross-file import was
181.5 µs, including snapshot and provider checks. A static applicability
probe of 48 current engine Python files found 2,143 indexed call sites. It
declared no body invocation anchors and made no exact claims. Of those
sites, 2,133 were unknown and ten declined class execution. These counts
measure the narrow proof boundary under the probe assumptions.

### M04.3.1 ordinary frames and prefix completion

Generator classification follows the owning function's compiler scope.
Suspension syntax in a local annotation marks that function even though the
annotation is unevaluated. A nested function or lambda body has independent
classification. Ordinary direct-frame proof declines generator definitions.
Focused Scanner tests independently check compiled code-object flags without
executing the fixtures.

An absent RHS name and an unverified RHS lookup both stop prefix execution,
with distinct evidence. The evaluator leaves implicit special module names
unverified. A binding known present in the declared ordinary builtin
namespace may be copied without claiming its identity. The evaluator
continues to distinguish those values from absent slots, known non-callable
values, and justified callable identities. Callable lookup still precedes
argument evaluation.

The 12 original legacy assessments remain unavailable in their invocation
contexts. Each case had 19 static attempts selecting `service.py:1 render`
with `explicit_project_binding` origin and an empty invocation stack. The
ten unbound-local cases independently establish a lexical basis mismatch.
That fact does not supply an invocation-qualified target assessment.
Neither global case establishes a separate lexical basis mismatch.

The original 2,143-site applicability probe recorded 1,305
`unknown_invocation`, 655 `unknown_parameter`, 75
`unsupported_callable_expression` results classified unknown, 64
`unestablished_environment`, 19 `unverified_external_provider`, 15
`unknown_enclosing_value`, and ten `unsupported_class_execution`.
The probe requested fresh module entry for module-level sites. It requested
no abstract module entries or body invocation anchors. The 64 environment
declines represent unestablished fresh entry. No result had an opaque
execution prefix, unsupported lexical environment, or resource limit as its
reported first blocker.

Two expanded runs produced the byte-identical [M04.3.1 development
measurement](baselines/mission-04.3.1-working-tree.json), SHA-256
`54e9d4e90390c5c6149bee507c429c8b1c16f222c2cfd01df912b0f6da17fbc4`.
Its case payloads match M04.3. The measurement label and engine digest
identify the refinement separately.
