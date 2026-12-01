"""Observe production Python import evidence and legacy resolution in Scanner."""

import argparse
import ast
import hashlib
import importlib.metadata
import json
import logging
import os
import platform
import shutil
import subprocess
import sys
import tempfile
from dataclasses import asdict
from pathlib import Path
from unittest.mock import patch

import dr_source.core.scanner as driver
from benchmarks.precision.manifest import corpus_digest, project_files
from benchmarks.precision.runner import (DEPENDENCIES, HASH_SEED, ROOT, RULES, ScanWarnings,
                                         git, serialized_finding)
from dr_source.core.knowledge_base import KnowledgeBaseLoader
from dr_source.core.project_index import ProjectIndex
from dr_source.plugins.python.binding_evidence import ImportEnvironment, MemberEvidence, SourceSpan
from dr_source.plugins.python.call_binding import Builtin, CallEnvironment, InvocationContext
from dr_source.plugins.python.plugin import PythonAstAnalyzer
from dr_source.plugins.python.taint_visitor import PythonTaintVisitor

from .acceptance import REFERENCE, observation_receipt, score_contract
from .lexical import lexical_digest, load_lexical
from .manifest import MANIFEST, identity_key, load_manifest, span_for, validate_span
from .scoring import SCHEMA_VERSION, _attribute_legacy_attempt, score_legacy, score_semantic, verify_controls

ANALYZERS = {"python_ast": "dr_source.plugins.python.plugin:PythonAstAnalyzer"}


def adapter_request(case, project):
    """Expose only source location, query intent and environment assumptions."""
    query = case["query"]
    request = {"project": project, "kind": query["kind"], "span": dict(query["span"]),
               "assumptions": dict(case["assumptions"])}
    if "lexical" in case:
        request["invocation_context"] = case["lexical"]["context"]
    return request


def source_module(request):
    if request["kind"] == "call":
        return None
    span = request["span"]
    file = span["file"]
    tree = ast.parse((request["project"] / file).read_bytes())
    node = validate_span(span, {file: tree}, (ast.Import, ast.ImportFrom))
    return "." * node.level + (node.module or "") if isinstance(node, ast.ImportFrom) else node.names[0].name


def production_observation(plugin, request):
    assumptions = request["assumptions"]
    project = request["project"]
    span = dict(request["span"])
    span["file"] = str(project / span["file"])
    # Opt into the ordinary loader model only for the declared fixture environment.
    ordinary = (
        assumptions["python"] == "Python 3.9+ ordinary source loader, fresh module cache"
        and assumptions["environment"] == "Single fixture import root, standard builtins and no custom hooks. External providers are unverified."
        and assumptions["effects"] == "No out-of-fixture mutation. Written effects retain ordinary Python semantics."
    )
    fresh_entry = (
        Path(request["span"]["file"]).parent == Path(".")
        and assumptions["invocation"] == "Execute module statements in source order; inspect only the marked query."
    )
    environment = ImportEnvironment(str((project / assumptions["import_root"]).resolve()),
                                    sys.version_info[:2], ordinary,
                                    "fresh_top_level" if fresh_entry else "unknown")
    return plugin._import_evidence(request["kind"], SourceSpan(**span), environment)


def serialize_observation(evidence, case, relative, declaration_identity):
    def provider_identity(provider):
        return {**asdict(provider), "file": relative(provider.file)} if provider else None

    member = isinstance(evidence, MemberEvidence)
    provider = evidence.provider if member else evidence
    identity = declaration_identity if member else provider_identity
    coverage = evidence.coverage
    observation = {
        "id": case["id"], "query": case["query"], "decision": evidence.decision,
        "identity": identity(evidence.identity), "provider": provider_identity(provider.identity) if member and evidence.identity else None,
        "discovered": [identity(item) for item in evidence.discovered],
        "compatible": [identity(item) for item in evidence.compatible],
        "reason": evidence.reason, "detail": None, "legacy_assessment": None,
        "coverage": {"indexing": coverage.indexing, "import_environment": coverage.import_environment,
                     "limitations": [{**asdict(item), "relevant": True} for item in coverage.limitations]},
        "execution_errors": [],
    }
    # The scorer's schema is unchanged. Preserve production provenance next to its input.
    site = asdict(provider.site) if provider.site else None
    if site:
        site["span"]["file"] = relative(provider.site.span.file)
    environment = asdict(provider.environment)
    environment["root"] = relative(provider.environment.root)
    return {
        "observation": observation, "import_site": site, "declared_environment": environment,
        "required_files": [relative(path) for path in coverage.required_files],
        "provider_evidence": {
            "decision": provider.decision, "reason": provider.reason,
            "identity": provider_identity(provider.identity),
            "discovered": [provider_identity(item) for item in provider.discovered],
            "compatible": [provider_identity(item) for item in provider.compatible],
        },
    }


def _source_span(project, span):
    return SourceSpan(**{**span, "file": str(project / span["file"])})


def call_observation(plugin, request, case_id):
    project = request["project"]
    assumptions = request["assumptions"]
    declared = request["invocation_context"]
    ordinary = (assumptions["python"] == "Python 3.9+ ordinary source loader, fresh module cache"
                and assumptions["environment"] == "Single fixture import root, standard builtins and no custom hooks. External providers are unverified."
                and assumptions["effects"] == "No out-of-fixture mutation. Written effects retain ordinary Python semantics.")
    imports = ImportEnvironment(
        str((project / assumptions["import_root"]).resolve()), sys.version_info[:2], ordinary,
        "fresh_top_level" if declared["entry"] != "unknown_invocation" else "unknown",
    )
    invocation = InvocationContext(declared["entry"], tuple(_source_span(project, span) for span in declared["frames"]))
    proof = plugin._call_binding(_source_span(project, request["span"]), CallEnvironment(imports, ordinary),
                                 invocation)
    observed = proof.lexical

    def relative(file):
        return Path(file).relative_to(project).as_posix()

    def span_identity(span):
        return {**asdict(span), "file": relative(span.file)} if span else None

    def scope_identity(scope):
        if scope is None:
            return None
        return {"kind": scope.kind, **span_identity(scope.span), "sha256": scope.source.sha256}

    def target_identity(target):
        if isinstance(target, Builtin):
            return {"kind": "builtin", "module": "builtins", "name": target.name}
        if target is None:
            return None
        span = target.scope.span
        owner = target.owner
        names = []
        indexed = plugin.python_context.lexical_evidence._files[span.file]
        while owner.kind != "module":
            node = indexed.definitions[owner]
            names.append(node.name)
            owner = indexed.scopes[owner].parent
        return {"kind": "function", "name": target.name, "file": relative(span.file),
                "line": span.line, "column": span.column, "owner": ".".join(reversed(names)) or None}

    lexical = None
    scope = observed.scope
    if scope is not None and observed.route is not None:
        lexical = {
            "scope": {"kind": scope.identity.kind, "line": scope.identity.span.line,
                      "column": scope.identity.span.column},
            "lookup": "builtin" if proof.decision == "justified" and isinstance(proof.target, Builtin) else observed.route,
            "context": declared,
        }
    return {
        "observation": {
            "id": case_id, "query": {"kind": "call", "span": request["span"]},
            "decision": proof.decision, "reason": proof.reason,
            "identity": target_identity(proof.target), "provider": None,
            "compatible": [target_identity(item) for item in proof.compatible],
            "discovered": [{"kind": "function", "name": item.name, "file": relative(item.file_path),
                            "line": item.declaration_position[0], "column": item.declaration_position[1],
                            "owner": item.owner} for item in proof.discovered],
            "legacy_assessment": None, "execution_errors": [], "lexical": lexical,
            "detail": proof.detail,
            "coverage": {"indexing": "complete" if proof.indexing_complete else "incomplete",
                         "import_environment": "established" if proof.environment_established else "unknown",
                         "limitations": ([{"kind": "unsupported_semantics" if proof.decision == "unsupported"
                                           else "resource_exhaustion" if proof.reason in (
                                               "resource_exhaustion", "lexical_resource_exhaustion")
                                           else "missing_evidence",
                                           "relevant": True, "detail": proof.detail or proof.reason}]
                                         if proof.reason and proof.decision != "unbound" else [])},
        },
        "scope": scope_identity(scope.identity) if scope else None,
        "target_scope": scope_identity(proof.target.scope) if proof.target and not isinstance(proof.target, Builtin) else None,
        "declared_call_environment": {"root": relative(imports.root), "python_version": imports.python_version,
                                      "ordinary_single_root": imports.ordinary_single_root,
                                      "ordinary_builtins": proof.environment.ordinary_builtins,
                                      "requester_entry": imports.requester_entry},
        "parent": scope_identity(scope.parent) if scope else None,
        "lookup_parent": scope_identity(scope.lookup_parent) if scope else None,
        "binding_scope": scope_identity(observed.binding_scope),
        "name": observed.name, "structural_lookup": observed.route, "builtin_fallback": observed.builtin_fallback,
        "builtin_spelling": observed.builtin_spelling, "class_namespace_first": observed.class_namespace_first,
        "parameter_lookup": bool(scope and observed.name in scope.parameters),
        "invocation_context_verified": bool(proof.verified_frames
                                            and len(proof.verified_frames) == len(invocation.anchors)
                                            and proof.decision in ("justified", "unbound")),
        "verified_frames": [{"anchor": span_identity(anchor), "scope": scope_identity(frame)}
                            for anchor, frame in proof.verified_frames],
        "required_files": [relative(file) for file in proof.required_files],
        "origin": span_identity(proof.origin),
        "prefix_operations": [span_identity(span) for span in proof.prefix_operations],
        "imports": [{"module": site.module, "member": site.member, "alias": site.alias,
                     "span": span_identity(site.span)} for site in proof.import_sites],
    }


def assess_legacy(case, evidence, attempts, bypasses):
    """Assess actual claims. Static visits cannot stand in for observed frames."""
    claims = [(i, attempt) for i, attempt in enumerate(attempts) if attempt["selected"] is not None]
    applicable = [(i, attempt) for i, attempt in claims if _attribute_legacy_attempt(case, attempt) == "matching"]
    observation = evidence["observation"]
    if evidence["parameter_lookup"] and observation["reason"] == "unknown_parameter":
        invalid = [i for i, attempt in claims if attempt["origin"] == "explicit_project_binding"
                   and attempt["span"] == case["query"]["span"]]
        if invalid:
            return "binding_basis_invalidated", {"basis": "parameter_shadows_import", "attempts": invalid}
    if observation["reason"] == "unverified_external_provider" and evidence["imports"]:
        site = evidence["imports"][-1]
        local_name = site["alias"] or site["member"] or site["module"].split(".")[0]
        if site["span"] == evidence["origin"] and local_name == evidence["name"]:
            invalid = [i for i, attempt in applicable if attempt["origin"] == "candidate_backed"]
            if invalid:
                return "binding_basis_invalidated", {
                    "basis": "external_import_excludes_name_inference", "attempts": invalid,
                }
    if not applicable:
        if claims:
            return None, {"basis": "no_applicable_invocation_claim", "attempts": []}
        if bypasses or attempts:
            return "not_applicable", {"basis": "no_selected_legacy_target", "attempts": []}
        return None, {"basis": "no_legacy_observation", "attempts": []}
    target = observation["identity"]
    decision = observation["decision"]
    assessment = "undetermined"
    if decision == "unbound":
        assessment = "target_contradicted"
    elif decision == "justified":
        agreements = {attempt["selected"] == target for _, attempt in applicable}
        if len(agreements) == 1:
            assessment = "confirmed" if agreements.pop() else "target_contradicted"
    return assessment, {"basis": "exact_site_and_invocation", "attempts": [i for i, _ in applicable]}


def summarize_lexical(results):
    rows = [row for row in results if "lexical" in row]
    exact, boundaries, incorrect, missing = [], [], [], []
    for row in rows:
        evidence = row["production_evidence"]
        observation = evidence["observation"]["lexical"] if evidence else None
        expected = row["lexical"]
        if observation is None:
            missing.append(row["id"])
        elif (observation["scope"] == expected["scope"] and evidence["structural_lookup"] == "module"
              and expected["lookup"] == "builtin" and evidence["builtin_fallback"]
              and evidence["builtin_spelling"]):
            boundaries.append(row["id"])
        elif observation == expected:
            exact.append(row["id"])
        else:
            incorrect.append(row["id"])
    return {"contexts": len(rows), "exact": exact, "lookup_boundary": boundaries,
            "incorrect": incorrect, "unavailable": missing}


def observe_case(case, fixture, temporary):
    """Each wrapper delegates to the existing Scanner or visitor."""
    target = temporary.resolve() / "project"
    shutil.copytree(fixture, target)
    database = target.parent / "db"
    request = adapter_request(case, target)
    queried_module = source_module(request)
    fault = case["fault"]
    attempts, bypasses, errors, stack, index_order = [], [], [], [], []
    injected = []
    security_claims = []
    lexical_query = "lexical" in case
    category = None
    logs = ScanWarnings()
    logger = logging.getLogger("dr_source")

    original_attempt = PythonTaintVisitor._resolve_project_attempt
    original_simulate = PythonTaintVisitor._simulate_call
    original_visit = PythonTaintVisitor.visit_Call
    original_index = PythonAstAnalyzer.index
    original_analyze = PythonAstAnalyzer.analyze
    observations = []
    original_register = ProjectIndex.register_function
    original_sinks = KnowledgeBaseLoader.get_lang_ast_sinks
    original_classify = PythonTaintVisitor.check_source_or_sanitizer
    original_html = PythonTaintVisitor._html_escape_input

    def relative(path):
        return Path(path).resolve().relative_to(target).as_posix()

    def normalize(message):
        return message.replace(str(target), "<project>").replace(str(database), "<database>").replace(
            str(ROOT), "<checkout>")

    def identity(symbol):
        if symbol is None:
            return None
        line, column = symbol.declaration_position
        return dict(file=relative(symbol.file_path), name=symbol.name, kind="function",
                    owner=symbol.owner, line=line, column=column)

    def site(visitor, node):
        return span_for(relative(visitor.current_file), node)

    def context():
        return {"detector": category, "invocations": list(stack)}

    def sinks(loader, vuln_type, language):
        nonlocal category
        category = vuln_type
        return original_sinks(loader, vuln_type, language)

    def attempt(visitor, node):
        result, origin = original_attempt(visitor, node)
        span = site(visitor, node)
        if span == case["legacy_span"]:
            attempts.append({
                "span": span, "context": context(), "status": result.status.value,
                "reason": result.reason.value, "origin": origin.value,
                "candidates": [identity(symbol) for symbol in result.candidates],
                "selected": identity(result.symbol),
            })
        return result, origin

    def simulate(visitor, node, *args, **kwargs):
        stack.append(site(visitor, node))
        try:
            return original_simulate(visitor, node, *args, **kwargs)
        finally:
            stack.pop()

    def visit(visitor, node):
        if (visitor.project_index is not None and visitor.current_file is not None
                and site(visitor, node) == case["legacy_span"]):
            name = visitor._get_full_call_name(node)
            declaration = visitor.functions.get(name)
            if declaration is not None and not any(
                    name == sink or name.endswith("." + sink) for sink in visitor.sinks):
                bypasses.append({"span": site(visitor, node), "context": context(),
                                 "name": name, "declaration_position": [
                                     declaration.lineno, declaration.col_offset]})
        return original_visit(visitor, node)

    def record_security(visitor, node, model, name):
        if lexical_query and isinstance(node, ast.Call) and site(visitor, node) == case["legacy_span"]:
            security_claims.append({"span": site(visitor, node), "context": context(),
                                    "model": model, "syntactic_name": name})

    def classify(visitor, node):
        result = original_classify(visitor, node)
        if result[0] == "sanitizer":
            record_security(visitor, node, "sanitizer_name_match", result[1])
        return result

    def html(visitor, node, name):
        result = original_html(visitor, node, name)
        if result is not None:
            record_security(visitor, node, "html_transformation_match", name)
        return result

    def inject(stage):
        injected.append({"stage": stage, "file": fault["file"], "injected": True,
                         "reason": f"declared semantic fault: {stage}"})
        raise OSError(injected[-1]["reason"])

    def index(plugin, path, project_index):
        file = relative(path)
        index_order.append(file)
        if fault and fault["file"] == file and fault["stage"] == "before-registration":
            inject(fault["stage"])
        return original_index(plugin, path, project_index)

    def register(project_index, name, path, *args, **kwargs):
        if fault and fault["file"] == relative(path) and fault["stage"] == "after-partial-registration":
            inject(fault["stage"])
        return original_register(project_index, name, path, *args, **kwargs)

    def analyze(plugin, path):
        if relative(path) == request["span"]["file"]:
            if lexical_query:
                observations.append(call_observation(plugin, request, case["id"]))
            elif request["kind"] != "call":
                evidence = production_observation(plugin, request)
                if evidence is not None:
                    observations.append(serialize_observation(evidence, case, relative, identity))
        return original_analyze(plugin, path)

    def ordered(iterable, *args, **kwargs):
        if kwargs.get("desc") == "Indexing project":
            iterable = sorted(iterable, key=lambda path: (relative(path) != case["first_index"], relative(path)))
        return tqdm(iterable, *args, **kwargs)

    tqdm = driver.tqdm
    entries = [importlib.metadata.EntryPoint(name=name, value=value, group="dr_source.plugins")
               for name, value in ANALYZERS.items()]
    result = scanner = None
    logger.addHandler(logs)
    try:
        with patch.dict(os.environ, {"DR_SOURCE_DB_DIRECTORY": str(database)}), \
                patch.object(driver.importlib.metadata, "entry_points", return_value=entries), \
                patch.object(KnowledgeBaseLoader, "_get_default_search_paths", return_value=[str(RULES)]), \
                patch.object(KnowledgeBaseLoader, "get_lang_ast_sinks", sinks), \
                patch.object(PythonTaintVisitor, "_resolve_project_attempt", attempt), \
                patch.object(PythonTaintVisitor, "_simulate_call", simulate), \
                patch.object(PythonTaintVisitor, "visit_Call", visit), \
                patch.object(PythonTaintVisitor, "check_source_or_sanitizer", classify), \
                patch.object(PythonTaintVisitor, "_html_escape_input", html), \
                patch.object(PythonAstAnalyzer, "index", index), \
                patch.object(PythonAstAnalyzer, "analyze", analyze), \
                patch.object(ProjectIndex, "register_function", register), \
                patch.object(driver, "tqdm", ordered):
            scanner = driver.Scanner(str(target), timeout=10)
            result = scanner.scan()
    except Exception as error:
        errors.append({"stage": "scan", "file": None, "reason": normalize(f"{type(error).__name__}: {error}"),
                       "injected": False})
    finally:
        logger.removeHandler(logs)

    findings = []
    diagnostics = []
    registered = {"retained_module_file": None, "declarations": [],
                  "expected_files": [], "acknowledged_files": [], "successful_files": []}
    warnings = [normalize(message) for message in logs.resolution_warnings]
    if result is not None:
        if result.metrics.files_selected != len(project_files(fixture)):
            errors.append({"stage": "selection", "file": None,
                           "reason": "scanner selected a different fixture file count", "injected": False})
        findings = [serialized_finding(finding, target) for finding in result.findings]
        for event in result.diagnostics:
            span = dict(file=relative(event.file_path), line=event.line, column=event.column,
                        end_line=event.end_line, end_column=event.end_column)
            if span == case["legacy_span"]:
                diagnostics.append({"span": span, "call": event.call_name, "status": event.status.value,
                                    "reason": event.reason.value, "origin": event.origin.value,
                                    "candidates": [identity(symbol) for symbol in event.candidates]})
        plugins = scanner.extension_map.get(".py", [])
        if len(plugins) == 1:
            plugin = plugins[0]
            ledger = scanner.analysis_context._indexing
            for key, field in (("expected_files", ledger._expected), ("acknowledged_files", ledger._registered),
                               ("successful_files", ledger._succeeded)):
                registered[key] = sorted(relative(path) for path in field.get(id(plugin), ()))
            if plugin.python_context is not None:
                retained = plugin.python_context.target_file(queried_module) if queried_module else None
                registered["retained_module_file"] = relative(retained) if retained else None
        else:
            errors.append({"stage": "setup", "file": None, "reason": "expected one Python AST plugin",
                           "injected": False})
        registered["declarations"] = sorted(map(identity, scanner.project_index.functions), key=identity_key)

    for failure in logs.failures:
        message = failure["message"]
        if case["first_index"] is not None and message.startswith("Ambiguous Python module "):
            warnings.append(normalize(message))
        elif ("namespace-layout" in case["characteristics"] and failure["kind"] == "engine_warning"
              and message == f"Could not derive Python module for {target / (queried_module.replace('.', '/') + '.py')}"):
            warnings.append(normalize(message))
        elif (len(injected) == 1 and message.endswith(injected[0]["reason"])
              and str(target / fault["file"]) in message
              and message.startswith(("Error indexing Python file ", "Indexing failed for Python AST Analyzer "))):
            errors.append({**injected[0], "reason": normalize(message)})
        else:
            errors.append({"stage": failure["kind"], "file": None, "reason": normalize(message),
                           "injected": False})

    injected_count = sum(error["injected"] for error in errors)
    fault_evidence = None
    if fault is not None:
        retained = registered["retained_module_file"]
        declared = any(item["file"] == fault["file"] for item in registered["declarations"])
        registration = "other" if declared else ("absent" if retained is None else
                                                  "partial" if retained == fault["file"] else "other")
        fault_evidence = {**fault, "triggered": len(injected) == 1 and injected_count == 1,
                          "registration": registration,
                          "acknowledged": fault["file"] in registered["acknowledged_files"]}
    semantic_evidence = observations[0] if len(observations) == 1 else None
    if request["kind"] != "call":
        mismatch = semantic_evidence is None
        if semantic_evidence is not None:
            observed = semantic_evidence["observation"]
            complete_files = set(registered["acknowledged_files"]) & set(registered["successful_files"])
            required = set(semantic_evidence["required_files"])
            indexing = observed["coverage"]["indexing"]
            mismatch = (indexing == "complete" and (not required or not required <= complete_files)
                        or observed["reason"] == "incomplete_registration" and required <= complete_files)
        if mismatch:
            errors.append({"stage": "control", "file": request["span"]["file"],
                           "reason": "production indexing evidence disagrees with harness",
                           "injected": False})
    attempts.sort(key=identity_key)
    if lexical_query and semantic_evidence:
        assessment, provenance = assess_legacy(case, semantic_evidence, attempts, bypasses)
        observation = semantic_evidence["observation"]
        observation["legacy_assessment"] = assessment
        semantic_evidence["legacy_assessment_provenance"] = provenance
        complete_files = set(registered["acknowledged_files"]) & set(registered["successful_files"])
        if (observation["coverage"]["indexing"] == "complete"
                and not set(semantic_evidence["required_files"]) <= complete_files):
            errors.append({"stage": "control", "file": request["span"]["file"],
                           "reason": "call proof disagrees with indexing receipts", "injected": False})
    receipt = {"errors": errors, "fault": fault_evidence, "index_order": index_order}
    if not verify_controls(case, receipt):
        errors.append({"stage": "control", "file": None, "reason": "declared indexing control did not hold",
                       "injected": False})
    errors.sort(key=identity_key)
    return {
        "id": case["id"], "query": case["query"], "assumptions": case["assumptions"],
        "truth": case["truth"], "expectation": case["expectation"],
        "control": {"fault": fault, "first_index": case["first_index"], "index_order": index_order},
        "execution": "error" if any(not error["injected"] for error in errors) else
        "expected_index_failure" if injected_count else "completed",
        "execution_errors": errors,
        "harness_evidence": receipt,
        "production_evidence": semantic_evidence,
        "legacy": {"span": case["legacy_span"], "attempts": sorted(attempts, key=identity_key),
                   "bypasses": sorted(bypasses, key=identity_key),
                   "unavailable_reason": None if attempts else "no_attempt_at_span" if case["legacy_span"]
                   else "no_legacy_call_labeled",
                   "diagnostics": diagnostics, "index_facts": registered, "warnings": sorted(warnings)},
        "findings": sorted(findings, key=identity_key),
        **({"lexical": case["lexical"], "security_model": {
            "claims": sorted(security_claims, key=identity_key),
            "unavailable_reason": None if security_claims else "no_instrumented_model_match_at_span",
        }} if lexical_query else {}),
    }


def engine_digest():
    digest = hashlib.sha256()
    tracked_and_new = git("ls-files", "--cached", "--others", "--exclude-standard", "--",
                          "dr_source", "pyproject.toml").splitlines()
    for name in sorted(set(tracked_and_new)):
        path = ROOT / name
        digest.update(name.encode("utf-8") + b"\0" +
                      (hashlib.sha256(path.read_bytes()).digest() if path.is_file() else b"missing"))
    return digest.hexdigest()


def run(case_ids, *, reference="M03.2"):
    revised = reference == REFERENCE
    if revised:
        reference = "M04"
    if reference not in ("M03.2", "M04"):
        raise ValueError("unknown semantic reference")
    lexical = reference == "M04"
    cases = load_lexical() if lexical else load_manifest(MANIFEST)
    if len(case_ids) != len(set(case_ids)):
        raise ValueError("duplicate case selection")
    missing = set(case_ids) - {case["id"] for case in cases}
    if missing:
        raise ValueError(f"unknown case IDs: {', '.join(sorted(missing))}")
    if RULES != ROOT / "dr_source/config/knowledge_base.yaml" or not RULES.is_file():
        raise ValueError("run against the checkout's DRSource source and factory rules")
    selected = [case for case in cases if not case_ids or case["id"] in case_ids]
    digest = lexical_digest(cases) if lexical else corpus_digest(cases, MANIFEST)
    with tempfile.TemporaryDirectory(prefix="drsource-semantic-") as directory:
        results = [observe_case(case, MANIFEST.parent / case["target"], Path(directory) / case["id"])
                   for case in selected]
    observations = {"schema_version": SCHEMA_VERSION, "observations": [
        row["production_evidence"]["observation"] for row in results if row["production_evidence"]
    ]}
    execution = {"corpus_sha256": digest, "cases": {row["id"]: row["harness_evidence"] for row in results}}
    original = score_semantic(selected, observations, reference, execution, reference=reference)
    report = {
        "schema_version": SCHEMA_VERSION,
        "measurement": "mission-04.3.1-development" if lexical else "mission-03.2-development",
        "execution_valid": all(row["execution"] != "error" for row in results),
        "execution_counts": {status: sum(row["execution"] == status for row in results)
                             for status in ("completed", "expected_index_failure", "error")},
        "metadata": {
            "version": importlib.metadata.version("dr_source"), "commit": git("rev-parse", "HEAD"),
            "engine_worktree_modified": bool(git("status", "--porcelain", "--untracked-files=all",
                                                  "--", "dr_source", "pyproject.toml")),
            "engine_sha256": engine_digest(), "python": platform.python_version(),
            "platform": f"{platform.system()} {platform.machine()}",
            "dependencies": {name: importlib.metadata.version(name) for name in DEPENDENCIES},
            "corpus_sha256": digest, "full_corpus": len(cases) == len(selected),
            "analyzers": ANALYZERS, "ruleset": "factory",
            "ruleset_sha256": hashlib.sha256(RULES.read_bytes()).hexdigest(),
            "python_hash_seed": HASH_SEED,
        },
        "legacy_metrics": score_legacy(selected, results, reference=reference),
        **({"lexical_structure": summarize_lexical(results)} if lexical else {}),
        "semantic": original,
        "cases": results,
    }
    if revised:
        receipts = {row["id"]: observation_receipt(row) for row in results if "lexical" in row}
        report["measurement"] = "mission-04.4.1-development"
        report["acceptance_contract"] = score_contract(selected, observations, execution, results, receipts, original=original)
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", action="append", default=[], help="Run only this case ID (repeatable)")
    parser.add_argument("--reference", choices=("M03.2", "M04", REFERENCE), default="M03.2")
    args = parser.parse_args()
    if os.environ.get("PYTHONHASHSEED") != HASH_SEED:
        os.execve(sys.executable, [sys.executable, "-m", "benchmarks.semantic.runner", *sys.argv[1:]],
                  {**os.environ, "PYTHONHASHSEED": HASH_SEED})
    try:
        report = run(args.case, reference=args.reference)
    except (OSError, ValueError, importlib.metadata.PackageNotFoundError, subprocess.SubprocessError) as error:
        print(f"Semantic benchmark infrastructure error: {error}", file=sys.stderr)
        return 2
    print(json.dumps(report, indent=2, sort_keys=True))
    return 0 if report["execution_valid"] else 2


if __name__ == "__main__":
    sys.exit(main())
