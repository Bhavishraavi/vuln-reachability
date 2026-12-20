import json
from pathlib import Path

from vex_audit.cli import main as cli_main
from vex_audit.patcher import verify_fixes_in_memory

PROJECT_ROOT = Path(__file__).resolve().parents[1]


def test_auto_patch_eliminates_all_reachable_cves():
    vuln_dir = PROJECT_ROOT / "datasets" / "vulnerable_service"
    result = verify_fixes_in_memory(vuln_dir, vuln_dir / "sbom.cdx.json")

    assert result.before.reachable_cves == 4
    assert result.before.reachable_critical_high == 3
    assert result.after.reachable_cves == 0
    assert result.after.reachable_critical_high == 0
    assert result.verified_zero_reachable is True
    assert len(result.patches) == 4
    assert all("--- a/" in p.unified_diff and "+++ b/" in p.unified_diff for p in result.patches)


def test_targeted_sbom_upgrade_when_code_mitigation_unavailable(tmp_path: Path):
    app_dir = tmp_path / "svc"
    app_dir.mkdir()
    (app_dir / "main.py").write_text(
        "import sqlparse\n"
        "\n"
        "def main(q: str):\n"
        "    return sqlparse.format(q)\n",
        encoding="utf-8",
    )
    sbom_path = tmp_path / "sbom.cdx.json"
    sbom_path.write_text(
        json.dumps(
            {
                "bomFormat": "CycloneDX",
                "specVersion": "1.5",
                "components": [
                    {"name": "sqlparse", "version": "0.4.3", "purl": "pkg:pypi/sqlparse@0.4.3"},
                    {"name": "pillow", "version": "9.3.0", "purl": "pkg:pypi/pillow@9.3.0"},
                ],
            }
        ),
        encoding="utf-8",
    )

    result = verify_fixes_in_memory(app_dir, sbom_path)
    assert result.before.reachable_cves == 1
    assert result.after.reachable_cves == 0
    assert result.verified_zero_reachable is True
    assert len(result.patches) == 1
    assert result.patches[0].file == "sbom.cdx.json"
    assert '"0.4.4"' in result.patches[0].patched_snippet
    # Unused transitive package pillow stays untouched
    assert '"9.3.0"' in result.patches[0].patched_snippet


def test_cli_scan_and_fix(tmp_path: Path):
    hard_dir = PROJECT_ROOT / "datasets" / "hardened_service"
    vex_out = tmp_path / "hardened.vex.json"
    sarif_out = tmp_path / "hardened.sarif"

    exit_hard = cli_main(
        [
            "scan",
            "--repo",
            str(hard_dir),
            "--sbom",
            str(hard_dir / "sbom.cdx.json"),
            "--max-reachable",
            "0",
            "--vex-out",
            str(vex_out),
            "--sarif-out",
            str(sarif_out),
        ]
    )
    assert exit_hard == 0
    assert vex_out.exists() and sarif_out.exists()

    vuln_dir = PROJECT_ROOT / "datasets" / "vulnerable_service"
    exit_vuln_fail = cli_main(
        [
            "scan",
            "--repo",
            str(vuln_dir),
            "--max-reachable",
            "0",
        ]
    )
    assert exit_vuln_fail == 2

    patches_out = tmp_path / "patches.json"
    exit_fix = cli_main(["fix", "--repo", str(vuln_dir), "--out", str(patches_out)])
    assert exit_fix == 0
    assert patches_out.exists()
