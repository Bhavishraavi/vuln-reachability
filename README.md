# Vulnerability Reachability & OpenVEX Prioritizer

A static Application & Supply-Chain Security analyzer that replaces noisy SBOM CVE lists with **AST call-graph reachability proof**. It parses Python application source code to trace live entrypoints (`FastAPI`/`Flask` routes, CLI commands, `__main__`) down to third-party library sinks, filters false positives via **condition-aware argument checks**, exports **OpenVEX v0.2.0** (`affected` vs `not_affected`) and **SARIF v2.1.0**, and synthesizes **verified code and minimal-SBOM fixes**.

## Architecture

![Vulnerability Reachability & OpenVEX Architecture](docs/architecture.svg)

## Reachability Classification & OpenVEX Mapping

| Verdict (`reachability.py`) | OpenVEX Status | OpenVEX Justification | Meaning |
| --- | --- | --- | --- |
| `REACHABLE` | `affected` | *(action required)* | An active entrypoint reaches an affected library symbol under unsafe argument conditions, producing a full call-path witness. |
| `UNREACHABLE_DEAD_CODE` | `not_affected` | `code_not_reachable` | Vulnerable sink exists inside unused helpers or legacy modules disconnected from all entrypoints. |
| `IMPORTED_SAFE_USAGE` | `not_affected` | `inline_mitigations_already_exist` / `vulnerable_code_not_in_execute_path` | Dependency is actively called, but only via safe APIs (`yaml.safe_load`) or hardened parameters (`autoescape=True`, `verify=True`, `resolve_entities=False`). |
| `NOT_IMPORTED` | `not_affected` | `vulnerable_code_not_in_execute_path` | Component exists in CycloneDX `sbom.cdx.json` (e.g., unused or transitive bloat) without any import in application source. |

## Supported Advisory Sinks & Condition Rules (`advisories.py` & `patcher.py`)

| CVE ID | Package | CWE | Sink Symbols Tracked | Condition Guard & Automated Fix |
| --- | --- | --- | --- | --- |
| `CVE-2020-14343` | `pyyaml` | `CWE-502` | `yaml.load`, `yaml.unsafe_load`, `yaml.full_load` | Flags missing/unsafe `Loader=`; patches to `yaml.safe_load(...)` |
| `CVE-2024-22195` | `jinja2` | `CWE-79` | `jinja2.Template`, `jinja2.Environment` | Flags disabled `autoescape`; patches to `Environment(autoescape=True)` |
| `CVE-2021-43818` | `lxml` | `CWE-611` | `lxml.etree.fromstring`, `parse`, `XML` | Resolves local/inline `XMLParser` bindings; injects `resolve_entities=False` |
| `CVE-2023-32681` | `requests` | `CWE-295` | `requests.get/post/put/delete/request` | Flags explicit `verify=False`; rewrites to `verify=True` |
| `CVE-2022-29217` | `pyjwt` | `CWE-347` | `jwt.decode` | Flags `verify_signature: False` or missing/`none` `algorithms`; enforces `HS256` |
| `CVE-2023-44271` | `pillow` | `CWE-400` | `PIL.ImageFont.truetype`, `ImageDraw.textlength` | Targeted SBOM upgrade when reachable |
| `CVE-2023-30640` | `sqlparse` | `CWE-1333` | `sqlparse.parse`, `format`, `split` | Targeted SBOM upgrade restricted to reachable sinks |
| `CVE-2021-33503` | `urllib3` | `CWE-1333` | `urllib3.util.parse_url`, `PoolManager.request` | Targeted SBOM upgrade when reachable |
| `CVE-2023-23931` | `cryptography` | `CWE-327` | `CipherContext.update_into`, `hashes.MD5` | Distinguishes `hashes.SHA256`; upgrades weak `MD5` / versions |
| `CVE-2022-24302` | `paramiko` | `CWE-362` | `RSAKey.write_private_key_file` | Targeted SBOM upgrade when reachable |

## Key Capabilities

- **Inter-Procedural Python AST Call Graph (`ast_graph.py`):** Resolves import aliases (`import pkg as alias`, relative imports), class `self.method` dispatch, and local variable parser bindings (`XMLParser`), while excluding `tests/` by default.
- **Condition-Aware Reachability Triage (`reachability.py`):** Computes shortest BFS call-path witnesses from HTTP/CLI/main entrypoints to vulnerable call sites and tracks noise-reduction percentages.
- **Auto-Patcher & In-Memory Proof (`patcher.py`):** Synthesizes unified code hardening diffs (plus targeted CycloneDX version bumps strictly for non-mitigable reachable sinks) and re-parses patched code in memory to prove reachable CVEs drop to `0`.
- **OpenVEX v0.2.0, SARIF v2.1.0 & Workbench UI (`vex_sarif.py`, `api.py`, `static/index.html`):** Exports machine-readable OpenVEX triage statements, emits SARIF alerts strictly for confirmed reachable sinks, and serves an interactive FastAPI workbench with a live Python/SBOM sandbox.

## Quickstart

```bash
python -m venv .venv
# Windows PowerShell:
.\.venv\Scripts\Activate.ps1
# macOS / Linux:
# source .venv/bin/activate

pip install -e ".[dev]"
```

### CLI Commands

```bash
# Audit vulnerable service fixture (exits non-zero when reachable > 0) and export OpenVEX + SARIF
vex-audit scan --repo datasets/vulnerable_service --max-reachable 99 --vex-out reports/output/vuln.vex.json --sarif-out reports/output/vuln.sarif

# Audit hardened service fixture (passes zero-reachable CI gate)
vex-audit scan --repo datasets/hardened_service --max-reachable 0

# Generate remediation diffs and verify reachable CVEs drop to 0 in memory
vex-audit fix --repo datasets/vulnerable_service --out reports/output/patches.json
```

### Launch the Web Workbench UI

```bash
vex-audit serve --host 127.0.0.1 --port 8005
```

Open `http://127.0.0.1:8005` to inspect call-path witnesses, preview OpenVEX/SARIF exports, verify live auto-patches, and test arbitrary Python snippets in the sandbox.

### Run Automated Tests

```bash
pytest -v
```
