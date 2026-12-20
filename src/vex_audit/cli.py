"""CLI entrypoint (`vex-audit`) for call-graph reachability scanning, fixing, and serving."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .models import ReachabilityStatus
from .patcher import verify_fixes_in_memory
from .scanner import run_repository_audit
from .vex_sarif import generate_openvex, generate_sarif


def _write_json(path_str: str, payload: dict) -> None:
    """Write formatted JSON output, creating parent directories if needed."""
    out = Path(path_str)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")


def _cmd_scan(args: argparse.Namespace) -> int:
    """Execute repository + SBOM reachability scan and print gate summary."""
    repo = Path(args.repo).resolve()
    sbom = Path(args.sbom).resolve() if args.sbom else (repo / "sbom.cdx.json")
    adv = Path(args.advisories).resolve() if args.advisories else None

    report = run_repository_audit(repo, sbom, advisories_path=adv, max_reachable=args.max_reachable)
    m = report.metrics
    gate_label = "PASS" if report.ci_gate_passed else "FAIL"

    print(
        f"Components={m.total_sbom_components} | CVEs={m.total_cves_evaluated} | "
        f"Reachable={m.reachable_cves} | DeadCode={m.unreachable_dead_code_cves} | "
        f"SafeUsage={m.safe_usage_cves} | NotImported={m.not_imported_cves} | "
        f"NoiseReduction={m.noise_reduction_pct}% | CI={gate_label}"
    )

    for finding in report.findings:
        if finding.status == ReachabilityStatus.REACHABLE:
            path_str = " -> ".join(finding.call_path)
            print(f"  [REACHABLE/{finding.severity.value}] {finding.cve_id} ({finding.package}): {path_str}")

    if args.vex_out:
        _write_json(args.vex_out, generate_openvex(report))
    if args.sarif_out:
        _write_json(args.sarif_out, generate_sarif(report))

    return 0 if report.ci_gate_passed else 2


def _cmd_fix(args: argparse.Namespace) -> int:
    """Synthesize automated fixes and prove reachable CVEs drop after in-memory re-scan."""
    repo = Path(args.repo).resolve()
    sbom = Path(args.sbom).resolve() if args.sbom else (repo / "sbom.cdx.json")
    adv = Path(args.advisories).resolve() if args.advisories else None

    result = verify_fixes_in_memory(repo, sbom, advisories_path=adv)
    print(
        f"Reachable CVEs {result.before.reachable_cves} -> {result.after.reachable_cves} | "
        f"Crit/High {result.before.reachable_critical_high} -> {result.after.reachable_critical_high} | "
        f"Patches={len(result.patches)} | VerifiedZero={result.verified_zero_reachable}"
    )

    if args.out:
        _write_json(args.out, result.model_dump())

    return 0 if result.verified_zero_reachable else 1


def _cmd_serve(args: argparse.Namespace) -> int:
    """Launch interactive FastAPI Reachability & OpenVEX Workbench server."""
    import uvicorn

    uvicorn.run("vex_audit.api:app", host=args.host, port=args.port, reload=False)
    return 0


def build_parser() -> argparse.ArgumentParser:
    """Configure CLI arguments and subcommands for `vex-audit`."""
    parser = argparse.ArgumentParser(
        prog="vex-audit",
        description="AST call-graph vulnerability reachability & OpenVEX prioritizer",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    scan_p = sub.add_parser("scan", help="Scan Python source + CycloneDX SBOM for reachable CVEs")
    scan_p.add_argument("--repo", required=True, help="Target repository directory")
    scan_p.add_argument("--sbom", default=None, help="Path to sbom.cdx.json (defaults to <repo>/sbom.cdx.json)")
    scan_p.add_argument("--advisories", default=None, help="Optional custom advisories JSON file")
    scan_p.add_argument("--max-reachable", type=int, default=0, help="CI gate threshold for reachable CVEs")
    scan_p.add_argument("--vex-out", default=None, help="Write OpenVEX v0.2.0 JSON report")
    scan_p.add_argument("--sarif-out", default=None, help="Write SARIF v2.1.0 report")
    scan_p.set_defaults(func=_cmd_scan)

    fix_p = sub.add_parser("fix", help="Synthesize security patches and verify reachability drops to zero")
    fix_p.add_argument("--repo", required=True, help="Target repository directory")
    fix_p.add_argument("--sbom", default=None, help="Path to sbom.cdx.json (defaults to <repo>/sbom.cdx.json)")
    fix_p.add_argument("--advisories", default=None, help="Optional custom advisories JSON file")
    fix_p.add_argument("--out", default=None, help="Write patch diffs & before/after JSON")
    fix_p.set_defaults(func=_cmd_fix)

    serve_p = sub.add_parser("serve", help="Start interactive FastAPI Workbench UI")
    serve_p.add_argument("--host", default="127.0.0.1")
    serve_p.add_argument("--port", type=int, default=8005)
    serve_p.set_defaults(func=_cmd_serve)

    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
