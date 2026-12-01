# Python semantic characterization

This corpus labels import providers, exported declarations, and call-site
bindings independently of vulnerability detection. It supplies the acceptance
controls for the first implementation work under [ADR 0006](../../docs/adr/0006-python-semantic-binding-evidence.md).
The [Mission 01 investigation](../../docs/python-semantic-resolution-investigation.md)
explains the legacy defects that motivated the controls. The existing
24-case precision benchmark remains an independent check on detector behavior.

From the checkout root in the project's configured Python environment:

```sh
python -m benchmarks.semantic.runner > semantic-report.json
python -m benchmarks.semantic.runner --case collision-module-first --case collision-package-first
```

JSON goes to stdout and Scanner progress goes to stderr. Exit 0 means the
selected measurement ran without unexpected execution errors, including when
the run verified a declared fault. Exit 2 means setup or execution failed.
Both outcomes are independent of semantic acceptance. A focused run has
`measurement_scope: partial` and can succeed locally without passing full
mission acceptance.
The benchmark lives outside the distributed runtime package.

## Ground truth and capability

[Manifest version 2](manifest.json) uses unique stable IDs, the language,
disjoint project-relative fixture directories, and these fields:

| Field | Meaning |
| --- | --- |
| `assumptions` | Import root, target Python semantics, environment, mutation limits, and invocation context. An unavailable argument or environmental fact is declared explicitly. |
| `query` | Provider, exported member, or call. Includes the exact project-relative source span. Import queries also store the requested module and nullable member as labels checked against the actual import. Call queries carry no module or member hint. Lines are one-based and columns are zero-based UTF-8 byte offsets with an exclusive end. Provider/member spans designate the requesting import. |
| `truth` | Independently labeled provider alternatives, exact identity when known, runtime rationale, and separate companion legacy-call truth. |
| `expectation` | First mission whose capability is evaluated, expected decision and machine-readable reason, exact compatible alternatives when ambiguous, import-environment proof requirement, and separately labeled legacy claim assessment where applicable. |
| `legacy_span` | Exact companion call to observe. Null when the fixture supplies no call. |
| `fault`, `first_index` | Declared indexing experiment with fault location and stage, or first file in the forced order. |
| `rationale`, `characteristics` | Case rationale and scenario tags. |

Provider identity uses module, source path and module/package kind.
Declaration identity uses source path, position, name, declaration kind and
owner. The validator checks exact AST spans, import spelling, declarations,
provider paths and expectation consistency. It rejects duplicate case IDs,
duplicate JSON fields, symlinks, overlapping projects and paths outside the
fixture tree. It inspects source structure for label integrity. It does not
derive Python binding results.

A collision under the ordinary fixture loader has a known runtime winner,
the package. The initial model must retain both providers as ambiguous.
Likewise, some excluded initializers have known runtime exports that the
initial model must decline. Evolving support changes a capability
expectation explicitly while preserving independent ground truth.

### Case inventory

| Query | Fixtures | Independent control |
| --- | --- | --- |
| Provider | `simple-provider` | Exact single module provider. |
| Provider | `collision-module-first`, `collision-package-first` | Same provider set under opposite indexing orders. Runtime package precedence is separately labeled. |
| Member | `same-name-member` | Exact exported declaration despite another module's same-name function. |
| Member | `dotted-member`, `empty-initializer` | Exact leaf declarations through ordinary packages with a docstring or empty initializer. |
| Member | `docstring-member`, `multiple-unique-members` | Optional module docstring and multiple distinct direct declarations leave exact exports. |
| Member | `index-before-registration`, `index-after-partial-registration` | Known fixture declaration, incomplete evidence in both failure stages. |
| Member | `external-singleton`, `missing-member` | Unknown external provider cannot justify a peer. An ordinary provider without the member supplies no export. |
| Member | `repeated-declaration`, `provider-import`, `reexport` | Repeated or imported bindings fall outside the first model. |
| Member | `initializer-effect`, `provider-class`, `provider-assignment` | Initialization effects require a decline even with a visible declaration. |
| Member | `decorated`, `default-argument`, `annotation` | Definition-time constructs outside the initial subset. |
| Member | `dynamic-attribute`, `namespace-package`, `relative-no-anchor` | Dynamic lookup and namespace layout are unsupported. An absent relative-import anchor leaves identity unknown. |
| Call | `direct-call`, `aliased-call`, `local-dispatch` | Direct, aliased, and local definitions with exact targets under the fixture assumptions. |
| Call | `shadow-before`, `shadow-after`, `import-after` | Reaching binding depends on order. The late import supplies no earlier callable. |
| Call | `unsupported-effect`, `parameter-shadow`, `later-local-write` | Unknown intervening effects, invalidated global lookup basis, and a provably unbound local. |
| Call | `same-line-calls` | Exact call span distinguishes two calls of the same name on one line. |
| Call | `legacy-external-finding` | Unavailable external target, fabricated legacy edge, and observed downstream finding. |

The initial proof subset excludes provider-side imports, so the positive
fixtures use ordinary import-free declarations. In particular, the Mission 01
provider importing `os` cannot serve as a must-justify control. A real package
that imports dependencies from its initializer can remain unsupported.

## Legacy adapter and injected failures

Each case copies the validated static project into a disposable directory,
uses a fresh Scanner and database, and loads only the shipped Python AST
analyzer and the factory YAML. The harness never imports or executes fixture
applications. Third-party plugins, local rule overlays, network services
and AI are excluded.

The adapter records committed Scanner diagnostics and findings at their
original locations. A wrapper around the Python visitor's project attempt
captures selected symbols omitted by diagnostics. Attempts are filtered by
exact call span and retain detector category and recursive call stack. The
category is observed during factory sink retrieval, and the stack wraps
legacy simulated calls. Multiplicity is preserved, including repeated
attempts with equal context and payload. A narrow call-visitor hook records
the local table bypass when the marked call is outside the sink branch.
It cannot turn a local table entry into a callable proof. No attempt at a
marked span is unavailable, even when a bypass was observed.

The harness reads retained module paths, registered declarations and private
current-scan ledger sets as legacy state. A before-registration fault raises
from the index hook before it delegates. An after-partial-registration fault
raises inside symbol registration after the module context is populated and
before the file is acknowledged. The normal Scanner/analyzer handlers must log
the specific injected failure. The independent harness receipt records the
observed stage and source file, confirmed trigger, absent or partial
registration, completeness acknowledgment state, and actual index order. The report keeps these controls distinct from
both ordinary completion and unexpected errors. It verifies the missing
acknowledgment and expected partial state. The collision controls force both
orders in the indexing iterator and preserve declaration candidates. All
patches exit with their case. Expected collision and namespace warnings are
kept as warnings. The adapter surfaces logged or escaping execution errors
and cannot detect all silent analyzer skips.

## Semantic input contract and scoring

The production adapter receives only the static project snapshot,
query kind, source span, and declared environment and invocation assumptions.
It derives actual import and callable spelling, lexical scope, provenance and
candidate facts from source and production indexes. The scorer and harness
retain case IDs, ground truth, expected reasons, candidate labels and fault
instructions outside that request. The legacy adapter observes retained module
paths for import queries using the source import at the exact span. It supplies
no inferred module hint for call queries.

`score_semantic` accepts a schema 2 observation envelope. Each record binds
the case ID to its full query identity and carries a decision, selected
identity, provider for a justified member, discovered candidates, compatible
alternatives, reason category, optional human detail, legacy assessment,
coverage, and separately reported execution errors. Discovered candidates
may include unrelated declarations. They have no bearing on binding
correctness. Compatible alternatives must equal the labeled ambiguity set,
the selected singleton for justification, or the empty set on these decline
controls. Each list rejects duplicate identities and is normalized before
comparison. Omitted observations are unavailable.

Reason categories distinguish module collision, incomplete registration,
unverified external providers, missing members, unsupported provider or
package initialization, unsupported namespace layout, missing relative import
anchors, and the call-site-specific declines. The scorer checks categories,
leaving human-readable detail free. Budget exhaustion cannot satisfy an
incomplete-registration or initialization control.

Coverage tracks relevant indexing separately from the import environment.
Justification, ambiguity and unbound proof require complete relevant indexing
and established import-environment evidence where the query depends on it.
Limitations are structured as informational, missing evidence, unsupported
semantics, resource exhaustion or explicit proof blockers, with relevance
recorded separately. Informational limitations and irrelevant evidence gaps
leave proof eligible. Relevant blockers prevent a proof from satisfying the
label. The scorer reports wrong identities separately from claims outside
the proof boundary. A missing proof by itself supplies no evidence that a
runtime target is wrong.

### Full and focused results

Full acceptance validates the checked-in manifest and fixture digest against
the pinned corpus identity, compares the exact case population and labels,
and requires an independent harness receipt for every case. Both collision
orders, both fault controls, all six M03.2 positives, and all deferred cases
must be accounted for. Missing observations cannot satisfy an active label.
Deferred M04 cases contribute no active expectations, and a justified claim
on those call sites blocks M03.2 acceptance. Focused tests and runs can
produce `local_result: pass` with `acceptance: partial`.

A fault control requires matching harness evidence for the actual trigger,
stage, file, registration state and absent acknowledgment. The semantic
decision must independently decline with `incomplete_registration` and
incomplete indexing coverage. A semantic self-report cannot establish an
injection. Execution events from both channels are coalesced per case by
stage, file and injection status. Unexpected errors take precedence and
produce `invalid_execution` even without semantic observations. The historical legacy reports show `unavailable`. The M03.2 runner
collects actual provider/member evidence, while call-site observations remain
unavailable. The runner never translates legacy `resolved` into a semantic
claim.

### Metrics

- Labeled cases include deferred cases. Coverage is correctly justified
  active positives divided by all active positives. The must-justify counts
  partition that denominator.
- Exact-identity accuracy divides accepted justified claims by all justified
  claims. An exported-member claim needs the exact provider and declaration.
  Zero claims yields null.
- Ambiguous-set accuracy divides exact compatible sets by active ambiguity
  labels. Sets are independent of candidate ordering.
- Unknown, unsupported and unavailable reasons are counted separately.
  Execution failure counts are per case, and execution event counts use the
  coalesced identities above.
- Legacy attempt counts are keyed by validated case IDs. Wrong, correct and
  undetermined describe selections per detector attempt, and name-based
  selections overlap those counts. Multiple detector passes are repeated
  observations of a call and do not measure independent call-site accuracy.

M03.2 requires all active labels, zero incorrect justified claims, zero
justified M04 call targets, and zero unexpected execution failures. Keep the
precision gate and resolution audit independent. M04 activates the call
controls and their legacy claim assessments.

## M03.2 production evidence

The adapter calls the private Python import-evidence query from within
Scanner's sealed analysis of the source containing the marked import. It
normalizes the production decision, coverage, source-span and alias
provenance, and provider/member identities. The same scan independently
records expected, acknowledged and successfully indexed files. The adapter
checks production coverage against those records. It passes no expected
decisions or identities to the Python frontend. The legacy trace, diagnostic
and finding collectors continue separately.

The model assumes one explicitly declared source root under the running
Python major/minor semantics. Native extensions, bytecode-only providers,
competing pre-cached modules, external search roots, custom import hooks,
and prior application mutation are excluded by the declared model.
Ordinary Python can use builtin and frozen providers before filesystem
sources. The query checks each requested module prefix against the target
interpreter's builtin names and frozen-module predicate, without importing
the provider or executing an initializer. A competing builtin or frozen
provider leaves project compatibility unproven.

Fresh application entry does not imply an empty interpreter module cache.
Proof requires an explicitly declared fresh root-level requester and a
supported statement prefix, such as an optional docstring and ordinary
function definitions. Nested requesters decline even with an empty package
initializer, since package entry is outside this proof model. Unknown prior
application execution and unsupported statements before the import also
decline. These checks concern requester entry separately from provider
initialization. The adapter maps the pinned fixture's declared module-order
invocation and root-level source to the fresh-entry model; it passes no
expected result. The evidence retains the declared environment and entry
context alongside the checked source/index facts. Coverage marked
`established` means the declared model is applicable to the query. It does
not verify an arbitrary live import environment or establish call binding.

The frontend extracts facts once from the indexer's AST. Its proof subset
admits empty initializers, an optional docstring, and uniquely named direct
synchronous function declarations without decorators, defaults, annotations
or type parameters. The same checks apply to the provider and any relevant
package ancestor. Special module attributes, executable initialization,
namespace packages, relative imports without an anchor and unverified
external providers decline. Package member absence remains uncertain because
a submodule may satisfy the import. There is no missing-member proof for
implicit module attributes.

The query requires the requesting source and each relevant provider to be
present in the sealed current-scan ledger, acknowledged and successfully
indexed. A retained module path and partially registered declarations
cannot substitute for completion. Fresh queries reread relevant bounded
sources and compare byte digests. They decline unsupported encodings,
invalid compiler input, changed sources, non-regular files, and reused
Scanner state. Compilation checks source validity without executing modules.
The model accepts UTF-8 sources up to 1 MiB and module names up to 32
components. These checks assume a stable source snapshot rather than
providing an atomic filesystem snapshot.

The [M03.2 development measurement](baselines/mission-03.2-working-tree.json)
passes all 24 active expectations, including six exact proofs and both
collision controls. The 11 deferred M04 call sites remain unavailable. The separate
[M03.2.1 development measurement](baselines/mission-03.2.1-working-tree.json)
records the import-environment and requester-entry refinement. It adds the
declared environment to semantic provenance and updates the engine identity.
The pinned decisions, legacy observations, and harness outcomes are unchanged.
The original M03.2 report is preserved byte-for-byte.
Both independently injected indexing faults are recorded. The development
measurement identifies the modified engine by its worktree content digest
and retains package metadata at 0.173.0.

On the development checkout, 46 Python files under `dr_source/` were
inspected. The ordinary layout check recognized 32 modules and nine package
initializers. Nine files met the initialization subset, all package
initializers. The first blocker in the other 37 was `import` (35) or
`from ... import ...` (two). In 11 warm local indexing comparisons, median
Python indexing time was about 68.4 ms with fact extraction disabled and
90.6 ms with it enabled. The median of 300 repeated supported dotted-member
queries inside a sealed Scanner analysis was about 201 µs. These are local
applicability and overhead observations, independent of vulnerability accuracy.

## Historical measurement

The original [schema 1 report](baselines/legacy-0.173.0.json) is preserved
byte-for-byte with SHA-256
`5de4608ccb45147ecd8a9b7621791dc6ad917be1861c4eac734bcdc4f411383d`.
The [schema 2 report](baselines/legacy-0.173.0-schema-2.json) was regenerated
from the same engine. Its corpus identity changed with the schema 2 labels
and source-only call queries. Each row now includes the independent harness
receipt. Call rows omit retained-module hints. Semantic summaries include
scope, coverage-boundary counts, and separate validity states. The report
hashes identify different contracts and cannot be compared as determinism
checks. The legacy selections, structured diagnostics, finding payloads and
execution classifications remain comparable.

Each report records the engine commit and worktree digest, versions, corpus
and factory-rule digests, and analyzer configuration. Fixed Python hash
seed, normalized paths and deterministic ordering make equivalent runs
reproducible. The reports characterize legacy behavior. Future implementations
must satisfy the independent manifest expectations.

## M04 lexical acceptance extension

The default M03.2 reference remains pinned. Use `--reference M04` to run the
separately pinned 68-case population. The
[lexical acceptance specification](lexical-review.md) records the review of
the original deferred calls, new controls, proof boundaries, scorer contract,
and proposed M04.2 and M04.3 stages. The
[M04.1.1 characterization](baselines/mission-04.1.1-characterization.json)
uses the unchanged production engine. It records real provider/member
evidence and legacy call observations. Full M04 acceptance fails while
production lexical decisions are unavailable.

### M04-v2 assessment contract

Run `python -m benchmarks.semantic.runner --reference M04-v2` to evaluate the
versioned contract. The default M03.2 reference and the original `--reference M04`
remain available. The revised command keeps the original M04 score under
`semantic` and adds `acceptance_contract`. The process exit code continues to
describe measurement execution. Read the acceptance fields for the gate verdict.

M04-v2 uses the same 68 cases and the original M04 corpus digest
`f53a97d79ea82b31fb7a7fea3e76111611ac265a1d75534797ccb8b98101002e`.
The [assessment overlay](m04-v2-assessments.json) gives separate target and basis
expectations and a rationale for each of the 44 call contexts. Its exact bytes
are pinned by SHA-256
`e3e76648bf0142154f22e48b0e8681502a53a7328227d4e8c6a9584f710b9112`.
The version and both digests define revised reference
`f3d59acba0c16536c8c2d5a2249c63587465c5be2727e664609f8ec091416501`.
The overlay contains no semantic ground truth or invocation premises.

The revised verdict requires all three dimensions to pass on the complete
population with valid independent execution receipts. Semantic scoring retains
the original identity, decision, reason, alternatives, indexing, environment,
and lexical requirements. The revised scorer also checks frame order, indexed
source hashes, and the required-file acknowledgments for call proofs.

Target comparison uses actual selected declarations at the exact source span
and with the observed ordered invocation anchors. The scorer retains stable
indices into the raw attempt list, including multiplicity. Applicable coverage
uses all 44 contexts as its denominator. Confirmation rate uses determinate
applicable comparisons, and confirmed per applicable also includes
undetermined comparisons in the denominator. A satisfied expectation of no
applicable claim, no selected target, or no observation adds zero confirmations.
The receipt covers the ordered raw observation streams before scoring. It detects
inconsistency or omission in the measurement pipeline and provides no
cryptographic attestation of the engine or report.

Basis scoring independently tests the inference behind a legacy claim. A
module-import selection at a function-local lookup invalidates that inference,
including a parameter whose runtime value is unknown. An explicit external
import invalidates a selected unrelated singleton name inference. Agreement
with an independently justified target leaves the original basis undetermined
when the available legacy record cannot establish how that target was inferred.
Determined basis coverage counts invalidated and independently established
bases over all call contexts.

The original M04 result is FAIL with twelve unavailable invocation-qualified
legacy assessments. Each affected case records 19 static selections with no
invocation frames. Ten local-binding controls satisfy the revised availability
expectation and invalidate the static import basis. The two global controls
satisfy the availability expectation and retain an undetermined basis.
`parameter-shadow` independently invalidates the static basis while its target
comparison is unavailable. `legacy-external-finding` has an applicable selection
with an undetermined target comparison and an invalidated name-inference basis.
The [M04.4 development report](baselines/mission-04.4-working-tree.json) records
the original and revised outcome for each case and the underlying observations.

#### M04.4.1 provenance checks

The [M04.4.1 development report](baselines/mission-04.4.1-working-tree.json)
uses the same overlay and reference. The scorer recomputes the original M04
verdict from the scored observations and harness evidence and rejects a
supplied verdict that disagrees.

Frame evidence must start with an anchor directly evaluated in the module.
Each following anchor must be directly evaluated in the body of the previous
claimed callee. The final body must contain the queried call for a complete
proof. The recorded prefix must match the preceding statements in each body
in order, and recorded imports must match the syntax of those statements.
This establishes structural consistency. Callee selection, including binding
through aliases, remains a production semantic claim.

The dependency check uses the declared ordinary import root and the actual
fixture layout. For each successful prefix import, the distinct source
provider and each ordinary ancestor package initializer must appear in both
the required-file list and completed indexing records. The check declines to
choose between competing paths or infer namespace package behavior. It
does not independently decide initialization effects, import precedence, or
the imported member's value. Binding-basis assessment requires a lexical
snapshot supported by completed source registration and remains independent
of a successful reaching-value proof.
