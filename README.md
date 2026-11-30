# DRSource

DRSource is a plugin-driven static application security testing (SAST) engine.
It combines regex checks, structural rules, and deterministic AST-based taint
analysis to report security-relevant operations and the evidence available
for each finding.

## Analysis capabilities

- **Taint analysis.** Models sources, sinks, and selected transformations and
  sanitizers by vulnerability category. Some analyzers track fields and
  propagate constants in supported expressions.
- **Cross-file analysis.** Follows supported calls between indexed files.
  Python recognizes selected absolute imports and retains explicit outcomes
  for unresolved, ambiguous, and unsupported calls.
- **Structural rules.** Supports Semgrep-style YAML constructs such as
  `patterns`, `pattern-either`, and `pattern-not`, including repeated
  metavariables within supported patterns. Rule support follows DRSource's
  own semantics.
- **Language frontends.** Uses Python's native AST and Tree-sitter frontends
  for supported languages. The YAML knowledge base supports factory, user,
  project, and CLI configuration layers.

## Supported Languages & Frameworks

- **Java**: Spring, Servlets, JDBC.
- **Python**: Flask, Django, FastAPI, standard library.
- **JavaScript/TypeScript**: Node.js (Express), Sequelize, Prisma, Axios, Browser-side JS.

## Boolean Rule Example

A Python structural rule can combine a match with an exclusion.

```yaml
SELF_COMPARISON:
  description: "Comparing a variable to itself is usually a bug."
  severity: "LOW"
  language_specific:
    python:
      patterns:
        - pattern: "$X == $X"
        - pattern-not: "1 == 1"
```

## Installation

Clone the repository and install in editable mode:

```sh
git clone https://github.com/thesp0nge/dr_source.git
cd dr_source
pip install --editable .
```

## Usage

```sh
# Standard scan of a directory
dr_source /path/to/codebase

# View full data-flow traces
dr_source --show-trace /path/to/codebase

# Export to SARIF for CI/CD integration
dr_source --export sarif --output report.sarif /path/to/codebase
```

## Library API

```python
from dr_source.core.scanner import Scanner

result = Scanner("path/to/project").scan()
for finding in result.findings:
    print(finding.vulnerability_type, finding.file_path, finding.line_number)

print(result.metrics.files_selected)
```

`ScanResult` and `ScanMetrics` are available from `dr_source.core.result`.
Result containers are immutable; findings and their traces are defensive copies
of Scanner state, but individual `Vulnerability` values remain mutable.
`files_selected` counts selected files, including work later skipped or failed.
Scanner still writes scan history to SQLite; persistence extraction is deferred.

`result.diagnostics`, `result.resolution_summary`, and
`result.resolution_origin_summary` describe recorded project-resolution attempts,
including explicit project bindings, candidate-backed lookups, and fallback
probes. They do **not** measure total application-call coverage; fallback probes
do not imply external-library ownership.

ASCII and SARIF reporters accept structured finding sequences:

```python
from dr_source.reports.ascii import ASCIIReport
from dr_source.reports.sarif import SARIFReport

print(ASCIIReport().generate(result.findings))
sarif = SARIFReport().generate(result.findings)
```

In 0.172.0 these reporter APIs replace dictionary inputs. JSON exports retain
their existing compatibility schema. See [ScanResult design](docs/adr/0004-scan-result.md)
and the [pre-1.0 versioning policy](docs/versioning.md) for API expectations.

## Development precision benchmark

The figures below come from the same curated 24-case Python development
corpus covering SQL injection and OS command injection. They describe this
corpus only. Coverage and accuracy on other languages, vulnerability categories,
and real-world projects require separate evaluation.

| Metric | 0.172.0 | 0.173.0 |
| --- | ---: | ---: |
| Precision | 62.50% | 80.00% |
| Recall | 41.67% | 66.67% |
| False-positive rate | 25.00% | 16.67% |
| F1 | 50.00% | 72.73% |

The regression gate compares each case and its finding evidence against an
approved reference, so an improvement elsewhere cannot conceal a lost
detection or a new false positive. [Benchmark and gate guide](benchmarks/README.md)

## License

DRSource is licensed under the MIT License.
