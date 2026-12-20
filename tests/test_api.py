from fastapi.testclient import TestClient

from vex_audit.api import app

client = TestClient(app)


def test_workbench_home_targets_and_scan():
    home = client.get("/")
    assert home.status_code == 200
    assert "Vulnerability Reachability" in home.text

    targets = client.get("/api/targets")
    assert targets.status_code == 200
    ids = [t["id"] for t in targets.json()["targets"]]
    assert ids == ["vulnerable_service", "hardened_service"]

    scan = client.get("/api/scan", params={"target": "vulnerable_service"})
    assert scan.status_code == 200
    body = scan.json()
    assert body["metrics"]["reachable_cves"] == 4
    assert body["metrics"]["suppressed_cves"] == 6
    assert body["ci_gate_passed"] is False

    missing = client.get("/api/scan", params={"target": "../secrets"})
    assert missing.status_code == 404


def test_fix_vex_sarif_and_sandbox_endpoints():
    fix_res = client.get("/api/fix", params={"target": "vulnerable_service"})
    assert fix_res.status_code == 200
    assert fix_res.json()["after"]["reachable_cves"] == 0
    assert fix_res.json()["verified_zero_reachable"] is True

    vex_res = client.get("/api/vex", params={"target": "vulnerable_service"})
    assert vex_res.status_code == 200
    assert len(vex_res.json()["statements"]) == 10

    sarif_res = client.get("/api/sarif", params={"target": "vulnerable_service"})
    assert sarif_res.status_code == 200
    assert len(sarif_res.json()["runs"][0]["results"]) == 4

    sandbox = client.post(
        "/api/sandbox",
        json={
            "code": (
                "from fastapi import APIRouter\n"
                "import yaml\n"
                "router = APIRouter()\n"
                "@router.post('/load')\n"
                "def ep(s: str):\n"
                "    return yaml.load(s, Loader=yaml.Loader)\n"
            ),
            "filename": "app.py",
            "components": [
                {"name": "pyyaml", "version": "5.3.1"},
                {"name": "pillow", "version": "9.3.0"},
            ],
        },
    )
    assert sandbox.status_code == 200
    data = sandbox.json()
    assert data["report"]["metrics"]["reachable_cves"] == 1
    assert data["report"]["metrics"]["not_imported_cves"] == 1
    assert len(data["openvex"]["statements"]) == 2

    bad_syntax = client.post(
        "/api/sandbox",
        json={"code": "def broken(:", "filename": "bad.py", "components": []},
    )
    assert bad_syntax.status_code == 400
