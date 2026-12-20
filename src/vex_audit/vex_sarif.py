"""OpenVEX v0.2.0 and SARIF v2.1.0 report exporters."""

from __future__ import annotations

from datetime import datetime, timezone
from pathlib import Path

from .models import AuditReport, ReachabilityStatus, Severity

SARIF_LEVEL_MAP = {
    Severity.CRITICAL: "error",
    Severity.HIGH: "error",
    Severity.MEDIUM: "warning",
    Severity.LOW: "note",
}


def generate_openvex(report: AuditReport, author: str = "vuln-reachability-vex") -> dict:
    """Serialize triage findings into a compliant OpenVEX v0.2.0 JSON document."""
    repo_name = Path(report.repo_path).name or "repository"
    now_iso = datetime.now(timezone.utc).isoformat()
    statements: list[dict] = []

    for finding in report.findings:
        purl = f"pkg:pypi/{finding.package.lower()}@{finding.installed_version}"
        stmt: dict = {
            "vulnerability": {
                "name": finding.cve_id,
                "description": finding.title,
            },
            "products": [
                {
                    "@id": purl,
                    "identifiers": {"purl": purl},
                }
            ],
            "status": finding.vex_status,
            "timestamp": now_iso,
        }
        if finding.vex_status == "affected":
            stmt["action_statement"] = finding.recommended_fix or (
                f"Upgrade {finding.package} to >={finding.fixed_version} or mitigate {finding.sink_symbol}."
            )
            stmt["action_statement_timestamp"] = now_iso
            stmt["x_reachability_witness"] = {
                "entrypoint": finding.entrypoint,
                "call_path": finding.call_path,
                "sink_file": finding.sink_file,
                "sink_line": finding.sink_line,
            }
        else:
            stmt["justification"] = finding.vex_justification or "vulnerable_code_not_in_execute_path"
            stmt["impact_statement"] = finding.rationale
        statements.append(stmt)

    return {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": f"https://openvex.dev/docs/{repo_name}/initial",
        "author": author,
        "role": "Automated AST Call-Graph Reachability Analyzer",
        "timestamp": now_iso,
        "version": 1,
        "tooling": "vuln-reachability-vex/0.1.0",
        "statements": statements,
    }


def generate_sarif(report: AuditReport) -> dict:
    """Export confirmed REACHABLE CVEs into SARIF v2.1.0 with file, line, and call-path proof."""
    reachable = [f for f in report.findings if f.status == ReachabilityStatus.REACHABLE]

    rules_seen: dict[str, dict] = {}
    results: list[dict] = []

    for finding in reachable:
        if finding.cve_id not in rules_seen:
            rules_seen[finding.cve_id] = {
                "id": finding.cve_id,
                "name": f"{finding.package}_{finding.cve_id}",
                "shortDescription": {"text": finding.title},
                "fullDescription": {"text": finding.recommended_fix or finding.rationale},
                "properties": {
                    "cwe": finding.cwe,
                    "severity": finding.severity.value,
                    "package": finding.package,
                },
            }

        witness = " -> ".join(finding.call_path) if finding.call_path else finding.rationale
        location = {
            "physicalLocation": {
                "artifactLocation": {"uri": finding.sink_file or report.sbom_path},
                "region": {"startLine": max(1, finding.sink_line or 1)},
            }
        }
        results.append(
            {
                "ruleId": finding.cve_id,
                "level": SARIF_LEVEL_MAP.get(finding.severity, "warning"),
                "message": {
                    "text": (
                        f"[{finding.severity.value}] {finding.cve_id} in {finding.package} "
                        f"({finding.installed_version}) is REACHABLE via: {witness}"
                    )
                },
                "locations": [location],
                "properties": {
                    "call_path": finding.call_path,
                    "entrypoint": finding.entrypoint,
                    "fixed_version": finding.fixed_version,
                },
            }
        )

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "vuln-reachability-vex",
                        "version": "0.1.0",
                        "rules": list(rules_seen.values()),
                    }
                },
                "results": results,
            }
        ],
    }
