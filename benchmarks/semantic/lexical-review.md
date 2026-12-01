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
