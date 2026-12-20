"""FastAPI Workbench API exposing reachability triage, patch verification, OpenVEX/SARIF, and sandbox."""

from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import HTMLResponse
from pydantic import BaseModel, Field

from .models import SbomComponent
from .patcher import verify_fixes_in_memory
from .scanner import run_repository_audit, run_sandbox_audit
from .vex_sarif import generate_openvex, generate_sarif

PROJECT_ROOT = Path(__file__).resolve().parents[2]
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"

DEMO_TARGETS: dict[str, tuple[Path, Path]] = {
    "vulnerable_service": (
        PROJECT_ROOT / "datasets" / "vulnerable_service",
        PROJECT_ROOT / "datasets" / "vulnerable_service" / "sbom.cdx.json",
    ),
    "hardened_service": (
        PROJECT_ROOT / "datasets" / "hardened_service",
        PROJECT_ROOT / "datasets" / "hardened_service" / "sbom.cdx.json",
    ),
}


class SandboxRequest(BaseModel):
    """Payload accepted by the Live Reachability & VEX Sandbox endpoint."""

    code: str = Field(..., min_length=1)
    filename: str = "app/routes.py"
    components: list[SbomComponent]


app = FastAPI(
    title="Vulnerability Reachability & OpenVEX Workbench",
    version="0.1.0",
)


def _resolve_target(target: str) -> tuple[Path, Path]:
    """Validate and resolve a named dataset target without allowing path traversal."""
    if target not in DEMO_TARGETS:
        raise HTTPException(status_code=404, detail=f"Unknown target '{target}'.")
    repo_path, sbom_path = DEMO_TARGETS[target]
    if not repo_path.exists() or not sbom_path.exists():
        raise HTTPException(status_code=404, detail=f"Dataset files missing for '{target}'.")
    return repo_path, sbom_path


@app.get("/", response_class=HTMLResponse)
def index() -> HTMLResponse:
    """Serve interactive Reachability & OpenVEX Workbench UI."""
    return HTMLResponse(STATIC_INDEX.read_text(encoding="utf-8"))


@app.get("/api/targets")
def list_targets() -> dict:
    """List built-in sample microservice targets."""
    return {
        "targets": [
            {
                "id": key,
                "label": "Vulnerable Microservice (10 CVEs -> 4 Reachable)"
                if key == "vulnerable_service"
                else "Hardened Microservice (5 SBOM CVEs -> 0 Reachable)",
            }
            for key in DEMO_TARGETS
        ]
    }


@app.get("/api/scan")
def api_scan(
    target: str = Query("vulnerable_service"),
    max_reachable: int = Query(0, ge=0),
) -> dict:
    """Scan selected dataset repository and return AST call graph + CVE triage metrics."""
    repo_path, sbom_path = _resolve_target(target)
    report = run_repository_audit(repo_path, sbom_path, max_reachable=max_reachable)
    return report.model_dump()


@app.get("/api/fix")
def api_fix(target: str = Query("vulnerable_service")) -> dict:
    """Run automated patch synthesis + in-memory AST re-verification for target."""
    repo_path, sbom_path = _resolve_target(target)
    return verify_fixes_in_memory(repo_path, sbom_path).model_dump()


@app.get("/api/vex")
def api_vex(target: str = Query("vulnerable_service")) -> dict:
    """Generate compliant OpenVEX v0.2.0 JSON for target."""
    repo_path, sbom_path = _resolve_target(target)
    report = run_repository_audit(repo_path, sbom_path)
    return generate_openvex(report)


@app.get("/api/sarif")
def api_sarif(target: str = Query("vulnerable_service")) -> dict:
    """Generate SARIF v2.1.0 JSON containing verified reachable sinks for target."""
    repo_path, sbom_path = _resolve_target(target)
    report = run_repository_audit(repo_path, sbom_path)
    return generate_sarif(report)


@app.post("/api/sandbox")
def api_sandbox(payload: SandboxRequest) -> dict:
    """Analyze custom Python code + SBOM component versions in memory."""
    try:
        report = run_sandbox_audit({payload.filename: payload.code}, payload.components)
    except SyntaxError as exc:
        raise HTTPException(status_code=400, detail=f"Python syntax error: {exc.msg} (line {exc.lineno})") from exc
    return {
        "report": report.model_dump(),
        "openvex": generate_openvex(report),
    }
