"""Call-graph reachability classifier correlating SBOM CVEs against AST sink paths."""

from __future__ import annotations

from .advisories import is_version_affected, normalize_package_name
from .ast_graph import RepoCallGraph
from .models import (
    AdvisoryEntry,
    ExternalCallSite,
    ReachabilityStatus,
    SbomComponent,
    ScanMetrics,
    Severity,
    VexFinding,
)

SEVERITY_ORDER = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
}


def is_unsafe_sink_call(advisory: AdvisoryEntry, call: ExternalCallSite) -> bool:
    """Evaluate advisory condition rules to distinguish vulnerable calls from safe mitigations."""
    if call.symbol not in advisory.affected_symbols:
        return False

    rule = advisory.condition_rule
    if rule is None:
        return True

    if rule == "yaml_unsafe_loader":
        loader = call.kwargs.get("Loader", "")
        return not any(safe in loader for safe in ("SafeLoader", "CSafeLoader", "BaseLoader"))

    if rule == "jinja_no_autoescape":
        autoescape = call.kwargs.get("autoescape", "").strip()
        if autoescape == "True" or "select_autoescape" in autoescape:
            return False
        return True

    if rule == "lxml_resolve_entities":
        parser_expr = call.kwargs.get("parser", "")
        if not parser_expr:
            return True
        resolved = call.local_bindings.get(parser_expr, parser_expr)
        return "resolve_entities=False" not in resolved.replace(" ", "")

    if rule == "requests_insecure_tls":
        return call.kwargs.get("verify", "").strip() == "False"

    if rule == "pyjwt_unverified":
        options = call.kwargs.get("options", "").replace(" ", "")
        algorithms = call.kwargs.get("algorithms", "").replace(" ", "")
        if "verify_signature':False" in options or 'verify_signature":False' in options:
            return True
        if not algorithms or "'none'" in algorithms.lower() or '"none"' in algorithms.lower():
            return True
        return False

    return True


def _format_call_path(graph: RepoCallGraph, fn_path: list[str], call: ExternalCallSite) -> list[str]:
    """Render a readable breadcrumb witness from entrypoint through internal helpers to sink."""
    steps: list[str] = []
    for qname in fn_path:
        node = graph.nodes.get(qname)
        steps.append(f"{node.file}:{node.name}" if node else qname)
    steps.append(f"{call.symbol} ({call.file}:{call.line})")
    return steps


def _evaluate_one_advisory(
    advisory: AdvisoryEntry,
    component: SbomComponent,
    graph: RepoCallGraph,
    reachable_paths: dict[str, list[str]],
) -> VexFinding:
    """Determine reachability status, witness path, and OpenVEX justification for one CVE."""
    pkg_imports = set(advisory.import_names)
    pkg_calls = [c for c in graph.external_calls if c.root_module in pkg_imports]
    unsafe_calls = [c for c in pkg_calls if is_unsafe_sink_call(advisory, c)]

    # 1. Exploitable reachable path from any entrypoint to an unsafe sink
    reachable_unsafe = [c for c in unsafe_calls if c.enclosing_function in reachable_paths]
    if reachable_unsafe:
        # Pick shortest path deterministically
        chosen = min(reachable_unsafe, key=lambda c: (len(reachable_paths[c.enclosing_function]), c.line))
        fn_path = reachable_paths[chosen.enclosing_function]
        ep_node = graph.nodes.get(fn_path[0])
        ep_label = f"{ep_node.file}:{ep_node.name}" if ep_node else fn_path[0]
        return VexFinding(
            cve_id=advisory.cve_id,
            package=component.name,
            installed_version=component.version,
            fixed_version=advisory.fixed_version,
            severity=advisory.severity,
            cwe=advisory.cwe,
            title=advisory.title,
            status=ReachabilityStatus.REACHABLE,
            vex_status="affected",
            vex_justification=None,
            rationale=(
                f"Active entrypoint {ep_label} reaches vulnerable sink `{chosen.symbol}` "
                f"at {chosen.file}:{chosen.line}."
            ),
            entrypoint=ep_label,
            call_path=_format_call_path(graph, fn_path, chosen),
            sink_file=chosen.file,
            sink_line=chosen.line,
            sink_symbol=chosen.symbol,
            recommended_fix=advisory.recommended_fix,
        )

    # 2. Unsafe sink exists in source code, but no entrypoint calls into it (dead/legacy code)
    if unsafe_calls:
        dead_call = min(unsafe_calls, key=lambda c: (c.file, c.line))
        return VexFinding(
            cve_id=advisory.cve_id,
            package=component.name,
            installed_version=component.version,
            fixed_version=advisory.fixed_version,
            severity=advisory.severity,
            cwe=advisory.cwe,
            title=advisory.title,
            status=ReachabilityStatus.UNREACHABLE_DEAD_CODE,
            vex_status="not_affected",
            vex_justification="code_not_reachable",
            rationale=(
                f"Sink `{dead_call.symbol}` exists at {dead_call.file}:{dead_call.line} inside "
                f"`{dead_call.enclosing_function}`, which is unreachable from any active entrypoint."
            ),
            sink_file=dead_call.file,
            sink_line=dead_call.line,
            sink_symbol=dead_call.symbol,
            recommended_fix="Remove dead helper or upgrade dependency during routine maintenance.",
        )

    # 3. Package is imported in the codebase, but only safe APIs / safe argument configurations are used
    if pkg_calls or (pkg_imports & graph.imported_roots):
        reachable_safe = [c for c in pkg_calls if c.enclosing_function in reachable_paths]
        if reachable_safe:
            safe_call = reachable_safe[0]
            justification = (
                "inline_mitigations_already_exist"
                if safe_call.symbol in advisory.affected_symbols
                else "vulnerable_code_not_in_execute_path"
            )
            detail = (
                f"Reachable call `{safe_call.symbol}` at {safe_call.file}:{safe_call.line} "
                f"uses safe configuration/API outside the vulnerable sink condition."
            )
        else:
            justification = "vulnerable_code_not_in_execute_path"
            detail = f"Package module `{sorted(pkg_imports & graph.imported_roots)[0]}` is imported without calling vulnerable symbols {advisory.affected_symbols}."

        return VexFinding(
            cve_id=advisory.cve_id,
            package=component.name,
            installed_version=component.version,
            fixed_version=advisory.fixed_version,
            severity=advisory.severity,
            cwe=advisory.cwe,
            title=advisory.title,
            status=ReachabilityStatus.IMPORTED_SAFE_USAGE,
            vex_status="not_affected",
            vex_justification=justification,
            rationale=detail,
            recommended_fix="Keep safe API pattern in place; schedule routine dependency update.",
        )

    # 4. Transitive or unused SBOM component never imported anywhere in application source
    return VexFinding(
        cve_id=advisory.cve_id,
        package=component.name,
        installed_version=component.version,
        fixed_version=advisory.fixed_version,
        severity=advisory.severity,
        cwe=advisory.cwe,
        title=advisory.title,
        status=ReachabilityStatus.NOT_IMPORTED,
        vex_status="not_affected",
        vex_justification="vulnerable_code_not_in_execute_path",
        rationale=(
            f"Component `{component.name}=={component.version}` appears in the CycloneDX SBOM "
            f"but its modules ({', '.join(advisory.import_names)}) are never imported in source."
        ),
        recommended_fix="Prune unused dependency or upgrade SBOM component opportunistically.",
    )


def analyze_reachability(
    components: list[SbomComponent],
    advisories: list[AdvisoryEntry],
    graph: RepoCallGraph,
) -> tuple[list[VexFinding], ScanMetrics]:
    """Correlate CycloneDX SBOM components and CVEs against the AST call graph."""
    comp_map: dict[str, SbomComponent] = {
        normalize_package_name(c.name): c for c in components
    }
    reachable_paths = graph.reachable_from_entrypoints()

    findings: list[VexFinding] = []
    for adv in advisories:
        comp = comp_map.get(normalize_package_name(adv.package))
        if not comp or not is_version_affected(comp.version, adv.fixed_version):
            continue
        findings.append(_evaluate_one_advisory(adv, comp, graph, reachable_paths))

    findings.sort(
        key=lambda f: (
            0 if f.status == ReachabilityStatus.REACHABLE else 1,
            SEVERITY_ORDER.get(f.severity, 9),
            f.cve_id,
        )
    )

    total = len(findings)
    reachable_count = sum(1 for f in findings if f.status == ReachabilityStatus.REACHABLE)
    dead_count = sum(1 for f in findings if f.status == ReachabilityStatus.UNREACHABLE_DEAD_CODE)
    safe_count = sum(1 for f in findings if f.status == ReachabilityStatus.IMPORTED_SAFE_USAGE)
    not_imp_count = sum(1 for f in findings if f.status == ReachabilityStatus.NOT_IMPORTED)
    suppressed = total - reachable_count
    reduction_pct = round((suppressed / total) * 100.0, 1) if total else 0.0
    crit_high = sum(
        1
        for f in findings
        if f.status == ReachabilityStatus.REACHABLE and f.severity in (Severity.CRITICAL, Severity.HIGH)
    )

    metrics = ScanMetrics(
        total_sbom_components=len(components),
        total_cves_evaluated=total,
        reachable_cves=reachable_count,
        unreachable_dead_code_cves=dead_count,
        safe_usage_cves=safe_count,
        not_imported_cves=not_imp_count,
        suppressed_cves=suppressed,
        noise_reduction_pct=reduction_pct,
        reachable_critical_high=crit_high,
    )
    return findings, metrics
