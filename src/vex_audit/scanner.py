"""High-level audit runner combining SBOM ingestion, AST call-graph triage, and gate checks."""

from __future__ import annotations

from pathlib import Path

from .advisories import load_advisories, load_sbom
from .ast_graph import build_call_graph, build_call_graph_from_sources
from .models import AuditReport, SbomComponent
from .reachability import analyze_reachability


def run_repository_audit(
    repo_path: Path,
    sbom_path: Path,
    advisories_path: Path | None = None,
    max_reachable: int = 0,
) -> AuditReport:
    """Scan a repository and CycloneDX SBOM, returning call-graph reachability results."""
    components = load_sbom(sbom_path)
    advisories = load_advisories(advisories_path)
    graph = build_call_graph(repo_path)
    findings, metrics = analyze_reachability(components, advisories, graph)

    return AuditReport(
        repo_path=repo_path.as_posix(),
        sbom_path=sbom_path.as_posix(),
        graph=graph.summary(),
        metrics=metrics,
        findings=findings,
        ci_gate_passed=(metrics.reachable_cves <= max_reachable),
        max_reachable_threshold=max_reachable,
    )


def run_sandbox_audit(
    sources: dict[str, str],
    components: list[SbomComponent],
    advisories_path: Path | None = None,
    max_reachable: int = 0,
) -> AuditReport:
    """Audit in-memory Python code snippets against supplied SBOM components for the sandbox."""
    advisories = load_advisories(advisories_path)
    graph = build_call_graph_from_sources(sources)
    findings, metrics = analyze_reachability(components, advisories, graph)

    return AuditReport(
        repo_path="sandbox://in-memory",
        sbom_path="sandbox://sbom.cdx.json",
        graph=graph.summary(),
        metrics=metrics,
        findings=findings,
        ci_gate_passed=(metrics.reachable_cves <= max_reachable),
        max_reachable_threshold=max_reachable,
    )
