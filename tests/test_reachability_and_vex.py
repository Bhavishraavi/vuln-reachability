from pathlib import Path

from vex_audit.models import ReachabilityStatus
from vex_audit.scanner import run_repository_audit
from vex_audit.vex_sarif import generate_openvex, generate_sarif

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_vulnerable_service_triage_and_noise_reduction():
    vuln_dir = PROJECT_ROOT / "datasets" / "vulnerable_service"
    report = run_repository_audit(vuln_dir, vuln_dir / "sbom.cdx.json", max_reachable=0)

    assert not report.ci_gate_passed
    assert report.metrics.total_sbom_components == 10
    assert report.metrics.total_cves_evaluated == 10
    assert report.metrics.reachable_cves == 4
    assert report.metrics.unreachable_dead_code_cves == 2
    assert report.metrics.safe_usage_cves == 1
    assert report.metrics.not_imported_cves == 3
    assert report.metrics.suppressed_cves == 6
    assert report.metrics.noise_reduction_pct == 60.0
    assert report.metrics.reachable_critical_high == 3

    by_cve = {f.cve_id: f for f in report.findings}
    assert by_cve["CVE-2020-14343"].status == ReachabilityStatus.REACHABLE
    assert by_cve["CVE-2024-22195"].status == ReachabilityStatus.REACHABLE
    assert by_cve["CVE-2022-29217"].status == ReachabilityStatus.REACHABLE
    assert by_cve["CVE-2023-32681"].status == ReachabilityStatus.REACHABLE
    assert by_cve["CVE-2021-43818"].status == ReachabilityStatus.UNREACHABLE_DEAD_CODE
    assert by_cve["CVE-2023-30640"].status == ReachabilityStatus.UNREACHABLE_DEAD_CODE
    assert by_cve["CVE-2023-23931"].status == ReachabilityStatus.IMPORTED_SAFE_USAGE
    assert by_cve["CVE-2023-44271"].status == ReachabilityStatus.NOT_IMPORTED


def test_hardened_service_passes_zero_reachable_gate():
    hard_dir = PROJECT_ROOT / "datasets" / "hardened_service"
    report = run_repository_audit(hard_dir, hard_dir / "sbom.cdx.json", max_reachable=0)

    assert report.ci_gate_passed
    assert report.metrics.total_cves_evaluated == 5
    assert report.metrics.reachable_cves == 0
    assert report.metrics.noise_reduction_pct == 100.0


def test_openvex_and_sarif_outputs():
    vuln_dir = PROJECT_ROOT / "datasets" / "vulnerable_service"
    report = run_repository_audit(vuln_dir, vuln_dir / "sbom.cdx.json", max_reachable=10)

    vex = generate_openvex(report)
    assert vex["@context"] == "https://openvex.dev/ns/v0.2.0"
    assert len(vex["statements"]) == 10
    affected = [s for s in vex["statements"] if s["status"] == "affected"]
    not_affected = [s for s in vex["statements"] if s["status"] == "not_affected"]
    assert len(affected) == 4
    assert len(not_affected) == 6
    assert all("justification" in s for s in not_affected)

    sarif = generate_sarif(report)
    assert sarif["version"] == "2.1.0"
    # SARIF reports strictly the 4 reachable CVEs, eliminating 6 noisy alerts
    assert len(sarif["runs"][0]["results"]) == 4
    assert all(r["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1 for r in sarif["runs"][0]["results"])
