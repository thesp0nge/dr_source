# ADR 0005: Return-value semantics for taint analysis

Status: Accepted

Acceptance records approval of the architectural direction and correctness
invariants. Implementation of receiver resolution, return summaries, or
constant-return suppression requires separate authorization.

## Context and verified defect

Python assignment propagation currently walks the right-hand-side AST for tainted
identifiers. When the expression is a call, this can transfer taint from an
argument to the assignment target without evidence about the returned value.
The opposite gap also exists. A callee may introduce a request source and
return it even when the caller provides no tainted arguments.

Mission 03.1 demonstrated both the value and the cost of removing the incorrect
SQL sanitizer. Mission 03 detected four vulnerable flows previously missed in the
12-case characterization matrix. It also exposed one confirmed false positive
and one finding whose return semantics are unknown. The isolated Mission 02
experiment reproduced the four assigned `custom.escape` changes by removing
only the factory entry. Mission 03's explicit HTML transformation supplied
evidence for the standard-library controls. In the false positive, a method
on a locally constructed `Recorder` returns fixed text regardless of its
argument. The body is present in the source, but Scanner recorded the call
as unresolved with no candidates. The incorrect HTML-escape sanitizer remains
removed. [Characterization fixtures](../../tests/plugins/test_python_sql_wrapper_characterization.py) · [Benchmark history](../../benchmarks/README.md) · [Accuracy investigation](../../benchmarks/precision/investigation.md)

The verified comparison baseline is 307 tests, 24 completed benchmark cases
with 70.00% precision, 58.33% recall, and 25.00% false-positive rate, plus 183
resolution sites and 51 audit findings. These are reference measurements for
future implementation, separate from proof of soundness. [Mission 03 measurement](../../benchmarks/precision/baselines/mission-03-working-tree.json)

## Current architecture and reusable components

| Component | Reuse and limits |
| --- | --- |
| `ProjectIndex` and `SymbolId` | Reuse language-scoped declaration identity and deterministic candidate discovery. The Python index registers top-level functions. Declaration identity alone supplies no receiver or dispatch proof. [ADR 0001](0001-project-index-symbol-identity.md) |
| Structured resolution and `PythonProjectContext` | Reuse candidate sets, explicit import evidence, and resolution diagnostics. The import context records supported top-level bindings. The legacy singleton fallback can yield a resolved status from a name match alone. That status is insufficient for suppressing taint. [ADR 0002](0002-structured-call-resolution.md) · [ADR 0003](0003-structured-scan-diagnostics.md) |
| Local discovery and recursive simulation | The local table is populated during traversal and keyed by bare name. It cannot establish which class or instance owns a method. The recursive visitor seeds tainted positional arguments and collects findings inside the selected body. It produces no return value or proof of all normal return paths. [Python visitor](../../dr_source/plugins/python/taint_visitor.py) |
| Assignment and bounded expression evaluation | The evaluator follows exact configured SQL source calls, addition, plain f-string interpolation, and narrowly modeled `html.escape` inputs. Arbitrary call return values remain opaque there. Legacy assignment and sink identifier traversal remain as compatibility fallbacks. They can over-propagate previously assigned taint and miss flows from inline arguments or callee-introduced sources. [Python analyzer](../../dr_source/plugins/python/plugin.py) |
| SQL models and reporting | Reuse existing source, transformation, sanitizer, sink, and evidence conventions. Sanitizer guarantees remain specific to the modeled vulnerability and operation. Keep return reasoning internal and preserve existing finding and execution boundaries. [Factory rules](../../dr_source/config/knowledge_base.yaml) · [ADR 0004](0004-scan-result.md) |

## Proposed semantic contract

For a call under a stated binding and analysis context, represent what is
known about its **normal returned value**. Three outcomes are useful when
consuming that evidence.

- **Proven independent of relevant untrusted input.** Every feasible normal
  return is covered and its value is independent of the relevant sources.
  Independence from formal parameters alone is insufficient when the body can
  read its own sources, captured state, or mutable globals.
- **Demonstrated tainted return.** A supported path carries a relevant source to
  a normal returned value. Evidence may depend on actual argument taint or on
  a source introduced inside the callee.
- **Unknown return semantics.** Available binding, body, path, model, or budget
  evidence cannot establish the value flow. An unknown result supplies no
  proof of safety or independence. Preserve existing taint evidence and
  findings while the legacy fallback remains in use for compatibility.

These outcomes alone are insufficient for composition. A summary needs
dependency evidence, including argument positions, any callee-introduced
sources, and relevant control dependence when a source chooses between
different returned values. It also needs coverage information. A demonstrated
tainted path can coexist with an unsupported path, so a join must retain both
facts. A proven-independent outcome requires complete coverage of feasible
normal returns within the documented model and a justified target binding.
Exceptional exits and calls with no normal result must not be represented
as clean returned values. An initial implementation can decline those cases.

Returned-value evidence is separate from the execution of the call, its
arguments, and its body. A function can execute a vulnerable operation before
returning a literal. Preserve those findings and their traces even when the
result is independently proven constant. The proposal defines no public enum
or finalized abstract domain.

## Alternatives and trade-offs

### Strategy A: bounded constant-return proof

An initial proof could recognize a synchronous, undecorated callable with a
single unconditional return of a supported immutable literal. The first
implementation could restrict the body to an optional docstring and that
return. It would consume proof from semantic resolution available at the
call site and suppress only assignment taint based on the returned value.
The existing analysis of actual arguments and the callee body would still run.

For an instance method, the proof needs a dominating receiver binding with a
known allocation and type, ownership of the selected method, and sufficient
facts to rule out reassignment, escaping aliases, or relevant mutation of
the receiver, class, or method before the call. The class and construction must
fall under a supported model. Plain syntax such as `obj = Class()` does not
establish these facts by itself.

Decline for ambiguous targets, name-only candidates, unsupported call
binding, rebinding or shadowing uncertainty, unknown inheritance, dynamic
dispatch, decorators, custom construction or metaclasses, descriptor behavior,
custom attribute lookup, monkey patching, reflection, or unmodeled module or
class mutations. Decline for conditional or multiple return paths, implicit
fallthrough, exceptions or unsupported execution paths, async or generator
bodies, calls in the return expression, and budget exhaustion. These are
initial proof boundaries. Larger cases need separate evidence and tests.

This could remove the `constant-assigned` false positive once the local
receiver is proven. It would recover none of the observed inline identity,
derived, or callee-source misses. An unsound binding or an incomplete return
proof could instead suppress real vulnerabilities. The current architecture
has insufficient receiver evidence to apply it to `Recorder.escape`.
A method-name rule or ad hoc receiver rule would make finding suppression
depend on an unproven call target. **Defer Strategy A for this case until a
semantic-resolution milestone establishes the required facts.**

### Strategy B: staged return-value summaries

Start with scan-local, demand-driven summaries for a small subset of Python
callables with justified bindings. Initially support simple synchronous bodies
with a single supported return and a restricted argument mapping. Summarize
literal returns, dependencies on supported formal arguments, and directly
modeled callee sources. Instantiate the evidence with actual argument taint at
the call site. Dependence on an argument describes value flow and does not by
itself imply taint.

Expand only with evidence for each feature. Merge feasible return paths
conservatively and retain unresolved paths as incomplete. Keep known
value-preserving transformations distinct from category- and context-dependent
sanitizer effects. Unknown calls and unsupported return expressions remain
unknown. Decline recursive cycles initially. Bound analyzed bodies, call
depth, and summary work, and record budget exhaustion as incomplete. A later
recursive fixed point would need separately justified termination and coverage.

Use deterministic declaration identity in a scan snapshot, combined with the
analysis model or ruleset identity when it affects summary semantics. Distinguish
reusable declaration summaries from call-site instantiation. If caching later
crosses scans, require content identity and invalidation for transitive model
or body changes. Use stable ordering for joined evidence and avoid object
identity as a cache key. Keep Python AST semantics in the frontend. Share only
semantic facts that another frontend can actually produce.

A supported summary could recover `sql-return-source` and the inline identity
and derived controls when their callees and value operations are proven. A
method summary would still need a receiver proof to remove the reproduced
false positive. Ignoring unsupported paths, hiding callee findings, or using
an overly broad sanitizer summary could introduce false negatives. For unknown
results, retain the legacy fallback temporarily for compatibility. This policy
can preserve both false positives and false negatives and provides no soundness
guarantee. Begin with Python SQL and evaluate any broader detector or language
adoption independently.

## Required correctness invariants

1. Suppression requires justified target binding and a complete return proof
   for the supported semantics. Unknown return semantics must never be
   interpreted as proof of safety or independence. An unknown result alone
   must never authorize clearing existing taint evidence or suppressing findings.
2. An argument-to-return dependency establishes taint only when the actual
   argument supplies relevant taint. Internal sources and control-dependent
   returns require explicit evidence.
3. A proven literal result can affect downstream value propagation only.
   Preserve evaluation of arguments and all existing callee findings.
4. Keep SQL-text argument selection, numeric conversion, and modeled HTML
   transformation behavior intact. Never restore HTML escaping as a SQL
   sanitizer or apply a sanitizer based on the name `escape`.
5. Keep analysis deterministic and bounded. Explain supported evidence and
   unknown reasons without conflating execution failures with semantic limits.
6. Retain legacy propagation for unresolved, ambiguous, unsupported, or
   budget-limited results as a transitional compatibility policy. It may
   preserve both existing false positives and false negatives.
7. Future return-value analysis must explicitly address the different treatment
   of previously assigned tainted arguments, inline tainted arguments, and
   callee-introduced sources. Validate all three with separate regressions.

## Incremental implementation plan

1. Review this contract and define which frontend facts establish an exact
   call binding, including how to express receiver ownership and the supported
   scope of mutation and rebinding checks. Keep the current behavior while
   the proof boundary is evaluated.
2. At the semantic-resolution milestone, add paired binding tests for local
   and imported callables, same-name declarations, and receiver cases.
   Introduce receiver support only under an explicitly approved subset.
3. At the interprocedural milestone, prototype Strategy B for independently
   proven simple targets. Begin with evidence-backed positive propagation.
   Enable literal-based suppression for Python SQL only after the binding
   and return proof gates pass. Widen the supported subset in independently
   tested steps.

## Regression and benchmark acceptance criteria

- Replace characterization assertions for corrected cases with independent
  security expectations. The constant method should remain clear in the
  supported subset. Identity, derived, and callee-introduced source cases
  should assert exact finding locations and traces as their features land.
  Leave unavailable return semantics labeled unknown.
- Add positive and negative binding controls for same-name methods, receiver
  rebinding, decorators, inheritance, and unsupported dispatch. Include a
  callee that performs a vulnerable operation before returning a constant,
  with an assertion that its internal finding survives. Add mixed returns,
  fallthrough, recursion, and budget controls as coverage expands.
- Preserve Mission 02 inline SQL detection, Mission 03 HTML transformation
  evidence, parameter binding, and existing numeric conversion controls.
  Check cross-file effects with the real Scanner and keep unrelated detector
  results stable.
- Rerun the complete suite, precision benchmark, and resolution audit.
  Compare individual findings and diagnostics. Explain intentional changes
  and investigate every unexpected delta or new execution failure. Preserve
  existing benchmark fixtures, labels, and historical measurements.

## Recommended release placement

This design is suitable for review during the `0.173.0` development train.
Keep it independent of approving or releasing Mission 03. Plan a future
MINOR capability release on the path to `0.180.0` once semantic binding and
interprocedural proofs are ready. Avoid scheduling suppression before its
binding prerequisites. This proposal leaves published metadata at `0.172.0`.

## Open architectural questions

- Which receiver subset and mutation assumptions can the Python frontend
  justify without introducing a partial dispatch mechanism that overstates
  certainty?
- How should locally proven bindings interoperate with existing resolution
  outcomes that currently include legacy singleton candidates?
- Which dependency and coverage facts should summaries carry for globals,
  closure captures, control dependencies, and context-specific sanitization?
- Where should summary budget and incomplete-path evidence live so they
  remain distinct from execution failures and call-resolution diagnostics?
- Which summary facts merit a language-independent interface once a second
  frontend demonstrates equivalent semantics?
