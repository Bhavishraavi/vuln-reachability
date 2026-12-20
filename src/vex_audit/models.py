"""Pydantic data models for AST call graphs, SBOMs, advisories, and OpenVEX findings."""

from __future__ import annotations

from enum import Enum
from typing import Literal

from pydantic import BaseModel, Field


class Severity(str, Enum):
    """Vulnerability severity levels ordered from highest to lowest."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ReachabilityStatus(str, Enum):
    """Exploitability classification produced by AST call-graph analysis."""

    REACHABLE = "REACHABLE"
    UNREACHABLE_DEAD_CODE = "UNREACHABLE_DEAD_CODE"
    IMPORTED_SAFE_USAGE = "IMPORTED_SAFE_USAGE"
    NOT_IMPORTED = "NOT_IMPORTED"


class SbomComponent(BaseModel):
    """Normalized component parsed from a CycloneDX SBOM."""

    name: str
    version: str
    purl: str = ""
    direct: bool = True


class AdvisoryEntry(BaseModel):
    """Vulnerability advisory mapped to code-level module/symbol sinks."""

    cve_id: str
    package: str
    import_names: list[str]
    vulnerable_version_spec: str
    fixed_version: str
    severity: Severity
    cwe: str
    title: str
    description: str
    affected_symbols: list[str]
    safe_alternatives: list[str] = Field(default_factory=list)
    condition_rule: str | None = None
    recommended_fix: str = ""


class FunctionNode(BaseModel):
    """Function, method, or module-level node in the repository call graph."""

    qualname: str
    module: str
    file: str
    name: str
    line: int
    end_line: int
    is_entrypoint: bool = False
    entrypoint_reason: str | None = None
    callees: list[str] = Field(default_factory=list)


class ExternalCallSite(BaseModel):
    """Resolved call from application code into an imported third-party library symbol."""

    file: str
    line: int
    col: int = 0
    enclosing_function: str
    symbol: str
    root_module: str
    call_source: str
    kwargs: dict[str, str] = Field(default_factory=dict)
    args: list[str] = Field(default_factory=list)
    local_bindings: dict[str, str] = Field(default_factory=dict)


class CallGraphSummary(BaseModel):
    """High-level summary metrics of the extracted repository call graph."""

    files_parsed: int
    functions_indexed: int
    entrypoints_count: int
    entrypoints: list[str]
    call_edges: int
    external_calls: int
    imported_roots: list[str] = Field(default_factory=list)


class VexFinding(BaseModel):
    """Reachability-triaged CVE finding with OpenVEX classification and witness path."""

    cve_id: str
    package: str
    installed_version: str
    fixed_version: str
    severity: Severity
    cwe: str
    title: str
    status: ReachabilityStatus
    vex_status: Literal["affected", "not_affected"]
    vex_justification: str | None = None
    rationale: str
    entrypoint: str | None = None
    call_path: list[str] = Field(default_factory=list)
    sink_file: str | None = None
    sink_line: int | None = None
    sink_symbol: str | None = None
    recommended_fix: str = ""


class ScanMetrics(BaseModel):
    """Aggregate CVE triage and false-positive reduction statistics."""

    total_sbom_components: int
    total_cves_evaluated: int
    reachable_cves: int
    unreachable_dead_code_cves: int
    safe_usage_cves: int
    not_imported_cves: int
    suppressed_cves: int
    noise_reduction_pct: float
    reachable_critical_high: int


class AuditReport(BaseModel):
    """Complete repository scan report including graph metrics, findings, and CI gate result."""

    repo_path: str
    sbom_path: str
    graph: CallGraphSummary
    metrics: ScanMetrics
    findings: list[VexFinding]
    ci_gate_passed: bool
    max_reachable_threshold: int = 0


class PatchChange(BaseModel):
    """Proposed code or SBOM patch eliminating a reachable CVE sink."""

    file: str
    cve_id: str
    description: str
    original_snippet: str
    patched_snippet: str
    unified_diff: str


class FixVerificationResult(BaseModel):
    """Before/after audit comparison proving automated fixes reduce reachable CVEs."""

    patches: list[PatchChange]
    before: ScanMetrics
    after: ScanMetrics
    before_findings: list[VexFinding]
    after_findings: list[VexFinding]
    verified_zero_reachable: bool
