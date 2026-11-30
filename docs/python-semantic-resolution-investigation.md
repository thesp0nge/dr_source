# Python semantic resolution investigation

Mission 01 audited [7209602f868a238406b625e3684e91e89cfb7b91](https://github.com/thesp0nge/dr_source/tree/7209602f868a238406b625e3684e91e89cfb7b91),
the clean main and origin/main revision for GitHub release v0.173.0. The local
run used Darwin arm64, CPython 3.9.6 and installed DRSource 0.173.0. The release
CI passed on 3.9, 3.11 and 3.13. The regression suite passed 410 tests. The
hash-seed-0 factory benchmark completed 24 cases (8 TP, 2 FP, 10 TN, 4 FN),
with no unexpected findings, duplicates or execution failures, and passed the
Mission 05.2 gate. The resolution audit recorded 183 events and 51 findings.
The benchmark environment recorded PyYAML 6.0.3, platformdirs 4.4.0, tqdm 4.70.1,
Tree-sitter 0.23.2, and grammar versions Java 0.23.5, JavaScript 0.23.1,
PHP 0.23.11 and Ruby 0.23.1.
These observations describe historical behavior and are unsuitable as desired
binding expectations.

## Method and reproduction

Use the audited checkout and editable installation. Run
`python -m pytest -q`, `python -m benchmarks.precision.runner` and
`python -m benchmarks.precision.gate --candidate /path/to/measurement.json`.
Use the repository's resolution-denominator audit for the 183-event comparison.
For the matrix, create one temporary source tree and fresh Scanner per row,
select only the shipped `python_ast` entry point, point
`KnowledgeBaseLoader._get_default_search_paths` at the checkout's factory YAML,
and set `DR_SOURCE_DB_DIRECTORY` to a disposable directory per project. Never
run the fixture programs. Record `ScanResult.diagnostics` and command/SQL AST
findings with relative paths. Wrap `_resolve_project_attempt` to capture the
selected `SymbolId` in the command pass (identified by its `os.system` sink).
Wrap `visit_Call` to record the local dictionary entry at the marked outer call
before normal traversal. For collision rows change only the Scanner indexing
iterator order. For failure rows raise `OSError` from the index hook on the named
file before it delegates to the original hook. Normalize temporary paths in logs.

Two normalized 37-row outputs were byte-identical (SHA-256
`705052ce36f42f390e706003c8c4b7e705a180592e1b868b7729134dfc26f483`).
The matrix transcribes the surviving probe JSON and script. The raw JSON and
harness were temporary and are not checked in. The experiment has no runtime
fixture traces or uninstrumented proof of actual Python execution. The harness
sampled marked lines and retained the last command-pass attempt per line, with
a separate projection of all recorded diagnostics on those lines. It did not
capture per-context attempt histories. Diagnostic events can come from other
configured detector passes, especially when the command pass handles a sink
before project lookup.

## Fixture vocabulary and results

Most rows use the following files and place the stated operation after the
source, unless the row describes a later statement. Assume normal single-root
Python imports, no extra globals, Flask input controlled by the caller,
POSIX shell interpretation for `os.system`, and a real SQL cursor where used.
Under those stated semantics, Red passes untrusted input to a shell and Blue
returns fixed text. An unavailable external implementation stays unknown.

```python
# red.py
import os
def render(value):
    os.system(value)

# blue.py
def render(value):
    return 'fixed'

# app.py source, appended after the row's imports
from flask import request
value = request.args.get('value')
```

The table gives the marked site as `app.py` unless otherwise indicated. E means
`explicit_project_binding`, C means `candidate_backed`, F means
`fallback_probe`. A named selection is resolved with reason `none` and that
declaration as its sole candidate. Red and Blue denote declarations at
`red.py:2` and `blue.py:1`. Candidate lists below are in observed order.
Declaration columns are zero, and owner/signature were absent. Unless indicated,
the command attempt has one matching legacy diagnostic at the marked site.
A dash in findings means no command or SQL AST finding.

| Probe and marked site | Structure and semantic expectation | Observed decision and candidates | Finding and interpretation |
| --- | --- | --- | --- |
| direct, 4 | `from red import render`, call `render(value)`, both modules present. Red. | E Red | red.py:3, correct |
| safe-import, 4 | Same with Blue imported. Blue. | E Blue | —, correct |
| module, 4 | `import red`, call `red.render(value)`, both modules present. Red. | E Red | red.py:3, correct |
| function-alias, 4 | `from red import render as run`, call `run(value)`. Red. | E unsupported, `unsupported_binding`, empty | —, known missed flow |
| module-alias, 4 | `import red as svc`, call `svc.render(value)`. Red. | E unsupported, `unsupported_binding`, empty | —, known missed flow |
| only-name, 3 | No import, only Red indexed, call `render(value)`. Unbound global. | C Red | red.py:3, fabricated edge |
| duplicate-name, 3 | No import, both modules indexed. Unbound global. | C ambiguous, `multiple_candidates`, Blue then Red | —, declaration ambiguity only |
| repeat-definition, 4 | Prefix Red file with Blue's two-line function. Import Red. Last definition at red.py:4. | E ambiguous, `multiple_candidates`, red.py:1 then :4 | —, known missed flow |
| import-overwrites-local, 6 | Prefix app with Blue's function, then import Red. Red. | Local bypass to app.py:1, no event | —, known missed flow |
| local-overwrites-import, 6 | Import Red, then define Blue's body in app. Local app.py:2. | Local bypass to app.py:2, no event | —, safe fixture; body bypassed |
| local-vulnerable, 6 | Prefix app with Red's file contents, no peer. Local app.py:2. | Local bypass to app.py:2, no event | —, known missed flow |
| parameter-shadow, 6 | Import Red and Blue as `benign`; define `wrapped(render)` containing the marked call; invoke `wrapped(benign)`. Blue in this invocation. | E Red | red.py:3, false positive |
| rebind-before, 6 | Same imports; `render = benign` before source and call. Blue. | E Red | red.py:3, false positive |
| rebind-after, 5 | Same imports; `render = benign` after call. Red. | E Red | red.py:3, correct |
| shadow-after-use, 6 | Same imports; inside `wrapped()`, call then assign `render = benign`; invoke wrapper. Unbound local. | E Red | red.py:3, fabricated edge |
| repeat-import, 4 | Import Red, call, then import Blue into same name. Red. | E Blue | —, wrong target and known missed flow |
| closure, 9 | Same imports as parameter-shadow; outer sets `render = benign`; inner declares `nonlocal render` and calls it; outer calls inner. Blue. | E Red | red.py:3, false positive |
| global-rebind, 8 | Same imports; wrapper declares `global render`, assigns `benign`, then calls. Blue. | E Red | red.py:3, false positive |
| conditional-import, 7 | `if flag` imports Red, else Blue, before source and call. If flag is supplied, target depends on flag; fixture does not supply it. | C ambiguous, `multiple_candidates`, Blue then Red | —, branch-dependent semantics outside experiment |
| star-import, 4 | `from blue import *`, both modules present. Blue under default exports. | C ambiguous, `multiple_candidates`, Blue then Red | —, unsupported binding |
| absolute-dotted-from, 4 | Empty pkg initializer, Red body in pkg/service.py; `from pkg.service import render`. Service. | E pkg/service.py:2 | pkg/service.py:3, correct |
| dotted-import, 4 | Same package; `import pkg.service`, call `pkg.service.render(value)`. Service. | E unsupported, `unsupported_binding`, empty | —, known missed flow |
| relative-import, pkg/app.py:4 | Same package; `from .service import render` inside pkg/app.py in package context. Service. | C pkg/service.py:2 | pkg/service.py:3, correct via name fallback |
| reexport, 4 | Initializer imports service's render; app uses `from pkg import render`. Service. | E unresolved, `explicit_target_not_found`, empty | —, known missed flow |
| external-fallback, 4 | `from external_adapter import render`, only Red indexed. External import, body unknown. | C Red | red.py:3, fabricated edge; external security unknown |
| incomplete-import, 4 | Direct row with injected Red indexing failure. Red in fixture, unavailable index evidence. | C Blue | —, wrong target and known missed flow |
| collision-file-first, 4 | `from mod import render`; Red body in mod.py, Blue body in mod/__init__.py. Package under fixture import assumptions. | E mod.py:2 | mod.py:3, false positive |
| collision-package-first, 4 | Same source, package indexed first. Package. | E mod/__init__.py:1 | —, correct by index order coincidence |
| receiver-vulnerable, 11 | Unsafe and Safe each define render; construct Unsafe. Unsafe.render. | F unresolved, `no_candidates`, empty | —, known missed flow |
| receiver-safe, 11 | Construct Safe instead. Safe.render. | F unresolved, `no_candidates`, empty | —, safe fixture, unsupported resolution |
| receiver-reassigned, 12 | Construct Unsafe then assign Safe instance before call. Safe.render. | F unresolved, `no_candidates`, empty | —, safe fixture, unsupported resolution |
| echo-control, 4 | Standard subprocess, inert peer. Trusted fixed POSIX echo, no shell. | Command sink handled before resolution; F/no candidates from another pass. No veto. | —, suppression available |
| echo-peer-path, 4 | Peer uses `os.path.join('a','b')`. Same execution semantics. | Same attempt pattern; peer veto. | app.py:4, false positive |
| echo-local-subprocess, 4 | Local subprocess.py defines inert run. Project stub. | No command attempt; E selects stub from another pass. Shadowing veto. | app.py:4, false positive against inert stub |
| echo-incomplete, 4 | Peer assigns `subprocess.run = replacement`; skip peer index. Identity proof unavailable. | No command attempt; other-pass F/no candidates. No registered veto, completeness fails. | app.py:4 retained; unknown execution |
| shadowed-html, 7 | Method on Fixed passed as `html` argument; returns string `'15'`. Fixed.escape. | Outer command attempt F/no candidates; three diagnostics on line across nested calls. | SQL app.py:7, false positive with mistaken HTML trace |
| shadowed-int, 6 | Local `int` returns argument unchanged. Local declaration. | Outer sink command attempt F/no candidates; inner int wasn't a marked site. | —, known missed SQL flow |

## Minimal counterexamples and mechanisms

For the collision, the table gives all files. The complete index returned
mod.py:2 followed by mod/__init__.py:1 in both orders. Both runs logged an
ambiguous module, but the file retained by `setdefault` became the only
candidate and was reported resolved. `PathFinder.find_spec("mod", [root])`
returned mod/__init__.py in both runs without importing it. This checks the
ordinary single-root fixture, with no claim about arbitrary import hooks.
[Module registration](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/project_context.py#L52-L62)
· [Candidate narrowing](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/taint_visitor.py#L247-L299)

For incomplete-import, the original index hook never ran for red.py. Scanner
logged the injected failure and continued. Missing registration took the
same path as an explicit external import; the sole remaining Blue candidate
was selected. With full indexing the identical direct fixture found red.py:3.
The echo-incomplete control retained the finding despite the missing peer veto.
[Import lookup](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/project_context.py#L91-L112)
· [Completeness ledger](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/core/context.py#L16-L67)

For repeated imports, use `from red import render`, the two source lines,
`render(value)`, then `from blue import render`. The file-wide map replaces
Red with Blue before the visitor evaluates the earlier call. For local
use-before-assignment, the later write makes `render` local throughout the
function, even before its first assignment. The same file-wide map overlooks
that classification. For the local bypass, concatenate red.py, the two source
lines and `render(value)` into app.py. The visitor discovers the callable,
but only the project branch runs simulation. The unseeded direct body walk
misses the parameter flow.
[Import collection](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/project_context.py#L64-L82)
· [Local discovery](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/taint_visitor.py#L125-L140)
· [Simulation branch](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/taint_visitor.py#L392-L435)

```python
# shadowed-html, separate app.py
import html
from flask import request
class Fixed:
    def escape(self, value):
        return '15'
def show(html):
    cursor.execute('SELECT id FROM items WHERE id = ' + html.escape(request.args.get('value')))
show(Fixed())
```

```python
# shadowed-int, separate app.py
from flask import request
def int(value):
    return value
value = request.args.get('value')
query = int(value)
cursor.execute('SELECT id FROM items WHERE id = ' + query)
```

At the HTML site, the three diagnostics are F/unresolved with reason
`no_candidates` and empty candidate sets, for `cursor.execute`, `html.escape`
and `request.args.get` respectively. The HTML trace says “Preserved SQL taint through html.escape at line 7,” but
the parameter hides the imported module and the actual method returns constant
SQL text. The `int` spelling triggers the sanitizer rule before propagation;
the actual function passes attacker-controlled text into the SQL expression.
[Assignment and model matching](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/taint_visitor.py#L148-L229)

Receiver probes concatenate `import os`, class Unsafe with an instance method
`render(self, value)` calling `os.system(value)`, class Safe with the same
method returning `'fixed'`, the allocation(s), the two source lines, and
`obj.render(value)`. The Python index registers top-level functions only.
[Python index hook](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/plugin.py#L27-L45)

## Subprocess applicability

Use `import subprocess`, the two source lines, then
`subprocess.run(['/bin/echo', '--', value], shell=False)` in app.py. For the
control add `marker=1` in peer.py. The local stub is
`def run(*args, **kwargs): return None`. The failed peer contains
`import subprocess` and `subprocess.run = replacement`.

To reproduce the project measurement, parse the 45 Python files under
`dr_source/` and run `_file_binding` independently on each tree. Attribute
the first matching rejection predicate using its actual `ast.walk` order
and pre-check, counting once per file. There were **19 vetoes (42.22%)**:
14 attributes named `path`, two attributes named `__setattr__`, two names
`getattr`, and one string literal referring to subprocess. Compared with
Mission 05.1 (18/45, 13 `path`), the only additional rejection was the
completeness ledger's `os.path.abspath` in core/context.py. The surviving
per-file result has SHA-256
`3e7bd1025ad9899ec5f8732954f282f41e07fb736e417b139df5ae4bb69b48a2`.
These are applicability counts. A project-wide veto can disable suppression
because of ordinary path operations. Real module rebinding, project-local
shadowing and relevant reflective mutation still require protection.
[Veto predicates](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/plugins/python/subprocess_model.py#L26-L74)
· [Additional path use](https://github.com/thesp0nge/dr_source/blob/7209602f868a238406b625e3684e91e89cfb7b91/dr_source/core/context.py#L32-L35)

## Separate maintenance work

- Update the versioning policy to record GitHub-only releases through 0.179.0
  and the explicit-owner-approval gate for PyPI publication at 0.180.0.
- Investigate Python 3.13 warning volume separately. Release CI reported 410
  tests and 5,376 warnings, including deprecated AST aliases and attributes,
  SARIF's `datetime.utcnow()`, and separate packaging warnings in build logs.
  [Release CI job](https://github.com/thesp0nge/dr_source/actions/runs/46458648815/job/141988486245)
