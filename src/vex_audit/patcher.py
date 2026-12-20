"""Automated code-level and targeted-SBOM patch synthesizer with in-memory re-verification."""

from __future__ import annotations

import copy
import difflib
import json
import re
from pathlib import Path

from .advisories import load_advisories, load_sbom, normalize_package_name
from .ast_graph import DEFAULT_EXCLUDE_DIRS, build_call_graph_from_sources
from .models import (
    AdvisoryEntry,
    FixVerificationResult,
    PatchChange,
    ReachabilityStatus,
    SbomComponent,
    VexFinding,
)
from .reachability import analyze_reachability


def _build_unified_diff(filename: str, before_text: str, after_text: str) -> str:
    """Create a concise unified diff between original and patched file content."""
    diff_lines = difflib.unified_diff(
        before_text.splitlines(keepends=True),
        after_text.splitlines(keepends=True),
        fromfile=f"a/{filename}",
        tofile=f"b/{filename}",
        n=2,
    )
    return "".join(diff_lines)


def _rewrite_yaml_line(line: str) -> str:
    """Convert unsafe yaml.load / unsafe_load / full_load calls to yaml.safe_load."""
    updated = re.sub(
        r"\byaml\.(?:unsafe_load|full_load|load)\(\s*([^,)]+)\s*,\s*Loader\s*=\s*[^)]+\)",
        r"yaml.safe_load(\1)",
        line,
    )
    if updated == line:
        updated = re.sub(r"\byaml\.(?:unsafe_load|full_load|load)\(", "yaml.safe_load(", line)
    updated = re.sub(r"\byaml\.load_all\(", "yaml.safe_load_all(", updated)
    return updated


def _rewrite_jinja_line(line: str) -> str:
    """Enable autoescape on Jinja2 Template() or Environment() calls."""
    if "Template(" in line:
        return re.sub(
            r"\b(?:jinja2\.)?Template\(([^)]+)\)",
            r"jinja2.Environment(autoescape=True).from_string(\1)",
            line,
        )
    if "autoescape=False" in line:
        return line.replace("autoescape=False", "autoescape=True")
    if "Environment(" in line and "autoescape=" not in line:
        return re.sub(r"Environment\(\s*", "Environment(autoescape=True, ", line)
    return line


def _rewrite_requests_line(line: str) -> str:
    """Enforce TLS certificate verification on requests HTTP calls."""
    return re.sub(r"\bverify\s*=\s*False\b", "verify=True", line)


def _rewrite_pyjwt_line(line: str) -> str:
    """Restore signature verification and strict HS256 algorithm allowlist on jwt.decode."""
    updated = re.sub(
        r"""options\s*=\s*\{\s*(['"])verify_signature\1\s*:\s*False\s*\}""",
        r'algorithms=["HS256"]',
        line,
    )
    updated = re.sub(
        r"""algorithms\s*=\s*\[\s*(['"])none\1\s*\]""",
        r'algorithms=["HS256"]',
        updated,
        flags=re.IGNORECASE,
    )
    if updated == line and "jwt.decode(" in line and "algorithms=" not in line:
        updated = re.sub(r"(jwt\.decode\([^)]+)\)", r'\1, algorithms=["HS256"])', line)
    return updated


def _rewrite_lxml_line(line: str) -> str:
    """Add resolve_entities=False XMLParser guard to lxml.etree parse calls."""
    if "XMLParser(" in line and "resolve_entities=" not in line:
        return re.sub(r"XMLParser\(", "XMLParser(resolve_entities=False, ", line)
    if re.search(r"\b(?:etree\.)?(?:fromstring|parse|XML)\(", line) and "parser=" not in line:
        return re.sub(
            r"(\b(?:etree\.)?(?:fromstring|parse|XML)\([^)]+)\)",
            r"\1, parser=etree.XMLParser(resolve_entities=False))",
            line,
        )
    return line


def _rewrite_cryptography_line(line: str) -> str:
    """Upgrade legacy MD5 hash primitive usage to SHA256."""
    return line.replace("hashes.MD5(", "hashes.SHA256(")


LINE_REWRITERS = {
    "CVE-2020-14343": _rewrite_yaml_line,
    "CVE-2024-22195": _rewrite_jinja_line,
    "CVE-2023-32681": _rewrite_requests_line,
    "CVE-2022-29217": _rewrite_pyjwt_line,
    "CVE-2021-43818": _rewrite_lxml_line,
    "CVE-2023-23931": _rewrite_cryptography_line,
}


def _collect_repo_sources(repo_root: Path) -> dict[str, str]:
    """Read all non-excluded Python source files into an editable POSIX-keyed map."""
    sources: dict[str, str] = {}
    for py_file in sorted(repo_root.rglob("*.py")):
        rel_parts = set(py_file.relative_to(repo_root).parts[:-1])
        if rel_parts & DEFAULT_EXCLUDE_DIRS:
            continue
        rel_path = py_file.relative_to(repo_root).as_posix()
        sources[rel_path] = py_file.read_text(encoding="utf-8")
    return sources


def _apply_code_patches(
    sources: dict[str, str],
    reachable_findings: list[VexFinding],
) -> tuple[dict[str, str], list[PatchChange]]:
    """Patch reachable sink call lines directly in source map and capture diffs."""
    patched = dict(sources)
    patches: list[PatchChange] = []

    by_file: dict[str, list[VexFinding]] = {}
    for finding in reachable_findings:
        if finding.sink_file and finding.sink_line and finding.cve_id in LINE_REWRITERS:
            by_file.setdefault(finding.sink_file, []).append(finding)

    for rel_file, file_findings in sorted(by_file.items()):
        original_text = patched.get(rel_file)
        if original_text is None:
            continue
        lines = original_text.splitlines()
        changed_cves: list[str] = []

        for finding in file_findings:
            idx = finding.sink_line - 1
            if 0 <= idx < len(lines):
                rewriter = LINE_REWRITERS[finding.cve_id]
                new_line = rewriter(lines[idx])
                if new_line != lines[idx]:
                    lines[idx] = new_line
                    changed_cves.append(finding.cve_id)

        if changed_cves:
            new_text = "\n".join(lines) + ("\n" if original_text.endswith("\n") else "")
            patched[rel_file] = new_text
            patches.append(
                PatchChange(
                    file=rel_file,
                    cve_id=", ".join(changed_cves),
                    description=f"Hardened reachable sink call(s) in {rel_file} for {', '.join(changed_cves)}.",
                    original_snippet=original_text,
                    patched_snippet=new_text,
                    unified_diff=_build_unified_diff(rel_file, original_text, new_text),
                )
            )

    return patched, patches


def _apply_targeted_sbom_upgrades(
    components: list[SbomComponent],
    sbom_path: Path,
    remaining_reachable: list[VexFinding],
) -> tuple[list[SbomComponent], PatchChange | None]:
    """Generate minimal SBOM version upgrades strictly for CVEs still reachable after code fixes."""
    if not remaining_reachable:
        return components, None

    upgrade_map = {
        normalize_package_name(f.package): (f.cve_id, f.fixed_version)
        for f in remaining_reachable
    }
    updated = copy.deepcopy(components)
    upgraded_cves: list[str] = []
    for comp in updated:
        norm = normalize_package_name(comp.name)
        if norm in upgrade_map:
            cve_id, fixed_ver = upgrade_map[norm]
            comp.version = fixed_ver
            upgraded_cves.append(cve_id)

    before_raw = sbom_path.read_text(encoding="utf-8") if sbom_path.exists() else "{}"
    try:
        sbom_doc = json.loads(before_raw)
    except Exception:
        sbom_doc = {"bomFormat": "CycloneDX", "specVersion": "1.5", "components": []}

    for item in sbom_doc.get("components", []):
        norm = normalize_package_name(item.get("name", ""))
        if norm in upgrade_map:
            item["version"] = upgrade_map[norm][1]

    after_raw = json.dumps(sbom_doc, indent=2) + "\n"
    patch = PatchChange(
        file=sbom_path.name,
        cve_id=", ".join(sorted(set(upgraded_cves))),
        description="Targeted dependency upgrades restricted to remaining reachable SBOM CVEs.",
        original_snippet=before_raw,
        patched_snippet=after_raw,
        unified_diff=_build_unified_diff(sbom_path.name, before_raw, after_raw),
    )
    return updated, patch


def verify_fixes_in_memory(
    repo_path: Path,
    sbom_path: Path,
    advisories_path: Path | None = None,
) -> FixVerificationResult:
    """Synthesize patches for reachable CVEs and prove reachability drops to zero in memory."""
    sources = _collect_repo_sources(repo_path)
    components = load_sbom(sbom_path)
    advisories: list[AdvisoryEntry] = load_advisories(advisories_path)

    before_graph = build_call_graph_from_sources(sources)
    before_findings, before_metrics = analyze_reachability(components, advisories, before_graph)
    reachable_before = [f for f in before_findings if f.status == ReachabilityStatus.REACHABLE]

    patched_sources, code_patches = _apply_code_patches(sources, reachable_before)
    mid_graph = build_call_graph_from_sources(patched_sources)
    mid_findings, _ = analyze_reachability(components, advisories, mid_graph)
    remaining_reachable = [f for f in mid_findings if f.status == ReachabilityStatus.REACHABLE]

    final_components, sbom_patch = _apply_targeted_sbom_upgrades(components, sbom_path, remaining_reachable)
    all_patches = list(code_patches)
    if sbom_patch:
        all_patches.append(sbom_patch)

    after_findings, after_metrics = analyze_reachability(final_components, advisories, mid_graph)
    return FixVerificationResult(
        patches=all_patches,
        before=before_metrics,
        after=after_metrics,
        before_findings=before_findings,
        after_findings=after_findings,
        verified_zero_reachable=(after_metrics.reachable_cves == 0),
    )
