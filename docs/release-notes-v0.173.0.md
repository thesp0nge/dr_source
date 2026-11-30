# DRSource v0.173.0 release notes

## Release overview

Version 0.173.0 establishes a measurable foundation for precision-focused
static analysis. It adds a curated development corpus and a case-level
regression gate, then uses that evidence to measure targeted Python analysis
corrections.

## What changed

- The Python precision benchmark scores labeled operations by category and
  exact location. The regression gate checks each outcome and finding
  observation against an approved measurement.
- The Python SQL detector recognizes inline request sources in modeled SQL
  text, including concatenation and plain f-string interpolation. Separately
  bound values stay outside the new check.
- The Python SQL detector preserves relevant taint through a narrowly modeled
  standard-library `html.escape` transformation. The factory SQL rules no
  longer list Django HTML escaping as a sanitizer. Built-in numeric conversion
  models remain in place.
- Python findings reached through cross-file analysis identify the callee's
  sink file and line. Caller evidence remains in the trace.
- The Python command detector recognizes a bounded invocation of trusted POSIX
  `/bin/echo` using standard-library `subprocess.run` with an explicit list or
  tuple and `shell=False`. Suppression requires complete indexing and binding
  registration in the current fresh scan.

## Measured benchmark results

Both measurements use the same curated 24-case Python development corpus for
SQL and OS command injection. Version 0.173.0 completed all cases with zero
unexpected findings, duplicates, or execution failures.

| Metric | 0.172.0 | 0.173.0 |
| --- | ---: | ---: |
| True positives | 5 | 8 |
| False positives | 3 | 2 |
| True negatives | 9 | 10 |
| False negatives | 7 | 4 |
| Precision | 62.50% | 80.00% |
| Recall | 41.67% | 66.67% |
| False-positive rate | 25.00% | 16.67% |
| F1 | 50.00% | 72.73% |

The remaining false positives are `cmd-quote` and `sql-receiver-recorder`.
The remaining false negatives are `cmd-branch-else-constant`,
`cmd-import-alias`, `cmd-local-argument`, and `sql-return-source`.
Version 0.173.0 matches the approved Mission 05.2 reference in every case.
These results describe this development corpus. Independent held-out and
external evaluation remains necessary. [Benchmark guide](../benchmarks/README.md) · [Approved reference](../benchmarks/precision/baselines/mission-05.2-working-tree.json)

## Compatibility and upgrade information

Install the 0.173.0 wheel in an environment with Python 3.9 or later.
The CLI invocation, plugin API, `ScanResult` contract, knowledge-base schema,
JSON output schema, ASCII and SARIF reporter interfaces, and eight factory
plugin entry points retain their existing interfaces. CLI and SARIF tool
versions come from installed metadata. The SARIF format remains `2.1.0`.

Expect intentional differences in some Python findings. Corrected sink
locations can change triage locations and cause equivalent findings from
multiple callers to share a deduplication key. Scanner retains the first
trace for that key. Removed HTML-sanitizer suppression can expose the legacy
assignment heuristic for unrelated wrappers that return a constant. Custom
sanitizer overlays retain their existing precedence.

## Known limitations

Python call resolution supports selected explicit imports and unique project
candidates. Aliases, receiver ownership, and runtime rebinding remain limited.
ADR 0005 defines the accepted direction for return-value semantics. Return
summaries, receiver resolution, and constant-return suppression remain
unimplemented.

The subprocess model assumes a trusted POSIX `/bin/echo` and an indexed
standard-library import. It covers neither other executables nor shell quoting,
computed shell modes, or executable overrides. Ordinary operations in
unrelated indexed files can activate a project-wide veto. Mission 05.1 observed
vetoes in 18 of 45 Python files in DRSource itself. That measures applicability
of the binding model.

Legacy fallback for unknown execution and return semantics is a transitional
compatibility policy with no general soundness guarantee. It can preserve both
false positives and false negatives. [Accepted return-value ADR](adr/0005-return-value-semantics.md)

## Development priorities toward 0.180.0

Strengthen semantic binding evidence before enabling return-value proofs or
refining the project-wide vetoes. Preserve current-scan indexing completeness.
Use the regression gate to protect the known development cases, and establish
independent held-out and external measurements before drawing broader accuracy
conclusions.
