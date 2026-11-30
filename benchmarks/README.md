# DRSource precision benchmark

This development benchmark measures detection decisions on 24 curated Python projects. It provides a repeatable baseline for engineering work toward the 0.180.0 milestone. A later held-out or external corpus should measure whether improvements generalize.

## Run locally

From the checkout root, in the project's configured Python environment:

```sh
python -m benchmarks.precision.runner
```

The runner writes JSON to stdout and scanner progress to stderr. Add a repeatable `--case ID` option to reproduce an individual case. Exit code `0` means all selected cases completed, regardless of their score. Exit code `2` means the setup failed or at least one case is incomplete. An incomplete run includes per-case failure evidence and its metrics cover completed cases only. Use the Python and dependency versions recorded in the baseline for an equivalent run. The runner relies on the Unix signal-based timeout in Scanner.

## Corpus and manifest

There are six vulnerable and six safe operations for each of SQL injection (CWE-89) and OS command injection (CWE-78). The 12 pairs cover direct and inline input, SQLite parameter binding and concatenation, overwrite order, integer conversion and HTML escaping, returned values, real versus lookalike receivers, POSIX shell interpretation versus fixed executable argument vectors, shell-word quoting, branch merges, local calls, and explicit cross-file imports with collisions or aliases. Fixtures are scanned as text and ASTs. The harness never imports or executes them.

The ground truth was specified from the APIs and code paths before scoring. Assumptions and rationale are outside the scanned source. SQLite tests treat request strings as arbitrary and use SQLite cursor semantics where applicable. The command cases use a POSIX shell when requested, a trusted fixed executable, and an argument position with no downstream command interpretation. Safety refers to the declared CWE at the designated operation. [SQLite parameter binding](https://docs.python.org/3/library/sqlite3.html#how-to-use-placeholders-to-bind-values-in-sql-queries) · [Subprocess security considerations](https://docs.python.org/3/library/subprocess.html#security-considerations) · [Shell-word quoting](https://docs.python.org/3/library/shlex.html#shlex.quote) · [HTML escaping](https://docs.python.org/3/library/html.html#html.escape)

[Manifest version 1](precision/manifest.json) has a `schema_version` and a nonempty `cases` list. Each entry requires the following fields.

| Field | Meaning |
| --- | --- |
| `id` | Stable unique lowercase slug, used with `--case` |
| `language` | `python` |
| `target` | Project directory relative to the manifest under `fixtures/python` |
| `cwe`, `category` | `CWE-89` / `SQL_INJECTION` or `CWE-78` / `COMMAND_INJECTION` |
| `vulnerable` | Boolean ground-truth label |
| `location` | Project-relative Python `file` and exact 1-based `line` of the operation |
| `rationale`, `assumptions` | Why the operation is classified as it is and the conditions for that label |
| `characteristics` | Unique nonempty scenario tags |
| `unsupported_scenario` | Known engine limitation for this scenario, or null. Informational and still scored when complete |

Projects must be disjoint and contain only regular Python files. The validator rejects symlinks and invalid operation locations.

## Isolation and integrity

Every case gets a new Scanner, analysis context, and index. Scanner indexes and analyzes the full case directory. The harness restricts entry-point discovery to the shipped Python AST, regex, and structural pattern analyzers, loads the in-package YAML with the normal loader, and restricts YAML search to that factory path. SQLite databases go under a temporary root via `DR_SOURCE_DB_DIRECTORY`, with a distinct directory per case. The temporary root is removed when the run ends. Project and user overlays, third-party entry points, dependency audit targets, external services, and AI are outside the run.

Scanner reports files selected, which can include files that failed analysis. The harness checks file selection against the manifest project and captures engine warnings and errors, including indexing, parsing, plugin failures, and per-file timeouts. Escaping exceptions are recorded. Known Python resolution warnings for unsupported, unresolved, or ambiguous bindings are kept separately and leave the case scoreable. This instrumentation depends on current scanner and analyzer logging. Skips silent in those interfaces and an independent process-wide watchdog are outside this benchmark.

## Scoring

One decision is scored per completed case. A match requires the exact project-relative file, line, and category. The category is the base engine vulnerability type before its detector suffix, such as ` (AST Taint)`. A vulnerable label with a match is TP and without one is FN. A safe label with a match is FP and without one is TN.

When multiple findings match, the first in deterministic order is retained as the match and the rest are surfaced as duplicates. This observes findings returned by ScanResult after Scanner's existing deduplication. Other findings are unexpected observations. Their presence cannot satisfy a positive label, and they do not add to the FP count because the manifest labels one operation per project.

The report gives raw counts and precision `TP/(TP+FP)`, recall `TP/(TP+FN)`, FPR `FP/(FP+TN)`, and F1 `2TP/(2TP+FP+FN)` globally and per category. Zero denominators serialize as null. Output includes sorted findings and cases, the factory YAML and corpus SHA-256 digests, package and dependency versions, Git commit, and engine worktree status. Corpus identity covers the raw manifest bytes and each fixture's relative path and content. A fixed Python hash seed makes analyzer evidence that depends on set iteration repeatable under the recorded environment. Timing and temporary paths are excluded from the baseline.

## Initial results

| Category | Cases | TP | FP | TN | FN | Precision | Recall | FPR | F1 |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| All | 24 | 5 | 3 | 9 | 7 | 62.50% | 41.67% | 25.00% | 50.00% |
| SQL injection | 12 | 3 | 1 | 5 | 3 | 75.00% | 50.00% | 16.67% | 60.00% |
| OS command injection | 12 | 2 | 2 | 4 | 4 | 50.00% | 33.33% | 33.33% | 40.00% |

All 24 cases completed, including both import-alias cases. There were no execution failures or duplicate findings and one unexpected finding with incorrect cross-file attribution. Two full runs produced byte-identical JSON. The existing diagnostic audit remained byte-identical across the mission with 183 sites and 51 findings. [Measured 0.172.0 baseline](precision/baselines/0.172.0.json) · [Accuracy investigation](precision/investigation.md)

## Mission 02 development measurement

The Python analyzer now recognizes an exact configured source call in explicitly modeled positional SQL-text arguments. It follows the value through binary addition used for concatenation and f-string fields with neither a conversion nor a format specifier. It records the call name and source line, and the finding trace also records the sink line. Existing assigned-variable evidence takes precedence when both forms appear in the same argument.

Matching uses the written callee name. It leaves import binding, shadowing, and receiver identity unresolved. The evaluator treats wrapper calls as opaque and skips subscripts, general return values, and keyword arguments. Legacy assignment and sanitizer behavior still applies, and the legacy keyword path can report a previously tainted identifier without checking its keyword role.

The only changed benchmark case was `sql-inline-source`, from FN to TP. `sql-inline-bound` remained TN and `sql-html-escape` remained FN. Global precision rose to 66.67% and recall to 50.00%, and command injection results held steady. The stored development report adds file-content SHA-256 digests for the two modified analyzer files to the runner metadata. The commit, worktree flag, corpus digest, and ruleset digest identify the remaining measurement inputs. The report represents the 0.173.0 development train with installed package metadata at 0.172.0. [Mission 02 working-tree measurement](precision/baselines/mission-02-working-tree.json)

## Mission 03 development measurement

The SQL fixture imports `escape` from the standard-library `html` module and
concatenates the returned text into an unquoted SQLite predicate. HTML escaping
replaces markup-significant characters and, by default, quotes. SQLite still
interprets the remaining digits, whitespace, equality signs, and Boolean
operators as SQL in that position. The parameter-bound regression holds the
statement grammar fixed while passing the escaped text separately. [Python HTML escaping](https://docs.python.org/3.9/library/html.html#html.escape) · [SQLite expressions](https://sqlite.org/lang_expr.html) · [SQLite parameter binding](https://docs.python.org/3.9/library/sqlite3.html)

The Python SQL model follows the first positional text argument of
`import html; html.escape(...)` and `from html import escape; escape(...)`
when the observed top-level import matches. It carries source and transformation
evidence through the supported SQL expression forms and direct assignments.
Contradictory imports, an already observed local `escape` function, and a known
project-local `html` module block the model. Runtime imports, rebinding, aliases,
keyword text arguments, and arbitrary wrapper return values remain outside this
model. Other SQL grammar contexts require their own analysis.

The factory rule removes `django.utils.html.escape` from Python SQL sanitizers.
Numeric conversions, explicit overlay precedence, and legacy leaf-name
normalization remain in place. This also removes the accidental blanket
suppression of unrelated `escape` calls. Legacy assignment propagation can
now surface a false positive when such a call receives an already-tainted
variable but returns a constant. The new transformation model does not
recognize that call.

Only `sql-html-escape` changed, from FN to TP. Global precision reached 70.00%
and recall reached 58.33%. The development report records the Git base, source
hashes, updated factory ruleset digest, and unchanged corpus digest. The audit's
183 events and 51 finding payloads matched the preflight run. [Mission 03 working-tree measurement](precision/baselines/mission-03-working-tree.json)

## Mission 04 development measurement

Python visitors now record the current file together with the finding line
when they emit evidence. For a recursive scan this is the callee file. The
analyzer uses that location when constructing the finding and preserves the
existing trace. Standalone visitors given only an AST still report line-only
evidence.

Only `cmd-import-argument` changed, from FN to TP. Its existing finding moved
from `app.py:4` to the sink at `renderers.py:4`. There were no remaining
unexpected findings or execution failures. The diagnostic audit retained all
183 events and 51 findings. Its sole finding change moved the command injection
from `inter_file_app.py:6` to `inter_file_utils.py:6`.

Scanner still deduplicates by file, line, vulnerability type, and message.
Multiple callers with matching keys now share a finding at the sink, with the
first trace retained. Different files, lines, categories, and messages can
still distinguish findings. Distinct operations on a single line with
identical keys can still collide. Traces remain text, with the same existing
caller and callee information. [Mission 04 working-tree measurement](precision/baselines/mission-04-working-tree.json)

## Mission 05 development measurement

The Python command injection detector models one process invocation. It
supports an indexed, unaliased top-level `import subprocess` followed by a
direct `subprocess.run` call with one positional literal list or tuple, a
fixed `/bin/echo` in the executable slot, and the sole keyword `shell=False`.
Expanded arguments, executable overrides, computed shell values, additional
options, and other executables use the existing analysis.

The binding check rejects contradictory imports, shadowing, reassignment,
attribute replacement, module references outside direct calls, and selected
dynamic access forms. Evidence of a conflict in an indexed file also blocks
the model, as does a project-local `subprocess` module or package. The
check assumes ordinary imports and the indexed source snapshot. Unseen
runtime modifications or import environments remain outside the proof.
Standalone analysis without indexed context keeps the legacy behavior.

Under the modeled target POSIX semantics, trusted `/bin/echo` can format its
output but does not interpret the data as shell commands or executable code.
The model neither relies on `--` as a universal option delimiter nor inspects
the operating system running the scanner. Output handling and risks from
other executables or interpreters require separate analysis. Argument
evaluation still runs through the visitor, and source taint remains in scope
for subsequent sinks. Retaining legacy command-injection analysis for
unsupported or unknown subprocess invocations is a transitional compatibility
policy with no general soundness guarantee. Unknown execution semantics
provide no proof of safety. Legacy analysis may retain both false positives
and false negatives. One existing gap is inline request calls passed directly
to unmodeled command sinks. [Python subprocess security considerations](https://docs.python.org/3.9/library/subprocess.html#security-considerations) · [GNU echo behavior](https://www.gnu.org/software/coreutils/manual/html_node/echo-invocation.html)

Only `cmd-argument-vector` changed, from FP to TN. Global precision rose
from 72.73% to 80.00%, with recall at 66.67%. The audit's 183 events and
51 individual findings matched the preflight run. [Mission 05 working-tree measurement](precision/baselines/mission-05-working-tree.json)

### Mission 05.1 measured applicability

Mission 05.1 inspected 45 Python files under `dr_source/`. Of those, 18
(40%) triggered binding rejection. The counts below record the first
rejection reason observed in each rejected file.

| First rejection reason | Files |
| --- | ---: |
| Attribute named `path` | 13 |
| Attribute named `__setattr__` | 2 |
| Name `getattr` | 2 |
| String literal referring to subprocess | 1 |

The project-wide policy prevents subprocess finding suppression whenever
any indexed file activates a veto. Ordinary, unrelated operations can
therefore disable the model throughout an otherwise eligible project. This
measurement describes where the binding model can apply. The reported 80%
precision describes the 24-case development benchmark and does not
establish real-world detection accuracy.

Refinement of binding evidence granularity is deferred to the future
semantic-resolution milestone. That work must preserve the current
indexing completeness guarantees.

### Mission 05.2 indexing completeness

Subprocess finding suppression requires successful indexing and binding
registration for every selected Python file in a fresh scan. If work fails,
times out, is interrupted, or registers no binding evidence, the scan keeps
the existing finding behavior. Registration from an earlier scan cannot
qualify. Completeness covers the selected, supported files in a stable source
snapshot. The existing project-wide binding vetoes still apply.

## Precision regression gate

Run the complete benchmark from the checkout root and compare the saved report
with the approved reference.

```sh
python -m benchmarks.precision.runner > /tmp/drsource-candidate.json
python -m benchmarks.precision.gate \
  --reference benchmarks/precision/baselines/mission-05.2-working-tree.json \
  --candidate /tmp/drsource-candidate.json
```

The gate reads existing reports and emits deterministic JSON. Its exit codes
are independent of the runner's.

| Code | Meaning |
| --- | --- |
| `0` | Valid, comparable reports with no blocking regression |
| `1` | Valid, comparable reports with one or more blocking regressions |
| `2` | Invalid, incomplete, incompatible, or unreadable report |

The default reference is the approved Mission 05.2 measurement. Its recorded
Git base is `6e664a74afd02380be947904fd28a79d766d4d73` because it was measured
with Mission 05.2 changes in the working tree. Its six engine file hashes match
the files subsequently committed in `55294055b671359c3fe5b5a2963661aef0cbb4a9`.
Preserve that historical identity. Reference advancement requires explicit
engineering approval and a separately reviewed measurement. The gate never
writes or promotes a reference. [Protected Mission 05.2 reference](precision/baselines/mission-05.2-working-tree.json)

Both reports must cover the full current manifest, with one row per case and
the exact ground-truth labels and operation locations. The gate recomputes
outcomes, finding partitions, and global and per-category metrics using the
existing scorer. It checks execution status and the validity flag against the
case records. The `scored` count is the completed-case count. Partial
`--case` runs and incomplete measurements are rejected, and undefined metrics
retain their JSON null values.

Both reports must match the current manifest and fixture digest, factory
ruleset mode, analyzer configuration, Python hash seed, and recorded Python
and dependency versions. Factory ruleset digest changes are explicitly
reported and remain eligible for case comparison. Engine commits, package
versions, and working-tree state describe implementation identity and can
differ. These checks establish comparability from declared inputs and test
internal report consistency. Report metadata alone cannot authenticate how
a scan was produced.

A TP becoming an FN or a TN becoming an FP blocks the gate, even when another
case improves and aggregate metrics stay identical. FN-to-TP and FP-to-TN
transitions are improvements. Existing FNs and FPs remain visible as debt.
The output also lists unchanged TP and TN cases.

New unexpected or duplicate observations block the gate. Removals are
reported as improvements. Within each case and partition, identity consists
of all serialized finding fields, including ordered trace steps, and
comparison preserves multiplicity. Changes to existing matched findings,
including message, trace, severity, and analyzer identity, are reported for
review. Those changes alone do not create a blocking regression or establish
trace correctness.

A future CI or release-validation job can produce a full runner report in the
reference environment and then invoke the gate as a separate step. Passing
protects the known outcomes and observations of this 24-case development
corpus. It establishes neither real-world detection accuracy nor general
soundness. Independent external evaluation is still needed for regressions
beyond the corpus.

## External evaluation

Plan a held-out comparison with Semgrep Community Edition and Opengrep. Pin each engine, ruleset revision and digest, runtime, enabled modes, and configuration. Use identical labeled operations, category mappings, and source locations. Document tool-specific rule provenance, result normalization, and behavior that requires unavailable engine features. Keep unsupported categories and incomplete runs visible alongside results on the shared category subset.

Evaluate OWASP Benchmark separately as an external corpus. Pin the suite and expected-results revision, check language and CWE overlap, and define an adapter from suite labels to the benchmark's scoring unit before comparing results. Preserve the suite's published expected outcomes and review the licenses of the engines, rulesets, and fixtures before running or redistributing evaluation materials. No external engines were installed or run for this mission. The 24-case corpus is deliberately small and has balanced classes for development. Its aggregate precision depends on that mix.

## Python semantic characterization

The separate [semantic corpus](semantic/README.md) measures binding decisions
and legacy resolution observations. Its M03.2 provider and exported-member
controls are specified independently of the production resolver. It leaves
the 24-case vulnerability benchmark and its regression gate intact.
