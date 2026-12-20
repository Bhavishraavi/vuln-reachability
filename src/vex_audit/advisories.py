"""Builtin vulnerability advisory catalog and CycloneDX SBOM loader."""

from __future__ import annotations

import json
import re
from pathlib import Path

from .models import AdvisoryEntry, SbomComponent, Severity

BUILTIN_ADVISORIES: list[dict] = [
    {
        "cve_id": "CVE-2020-14343",
        "package": "pyyaml",
        "import_names": ["yaml"],
        "vulnerable_version_spec": "< 5.4",
        "fixed_version": "5.4",
        "severity": Severity.CRITICAL,
        "cwe": "CWE-502",
        "title": "PyYAML arbitrary code execution via unsafe yaml.load / FullLoader",
        "description": "Calling yaml.load() or yaml.load_all() without SafeLoader allows arbitrary Python object deserialization.",
        "affected_symbols": ["yaml.load", "yaml.load_all", "yaml.unsafe_load", "yaml.full_load"],
        "safe_alternatives": ["yaml.safe_load", "yaml.safe_load_all"],
        "condition_rule": "yaml_unsafe_loader",
        "recommended_fix": "Replace yaml.load(...) with yaml.safe_load(...) and upgrade pyyaml>=5.4.",
    },
    {
        "cve_id": "CVE-2024-22195",
        "package": "jinja2",
        "import_names": ["jinja2"],
        "vulnerable_version_spec": "< 3.1.3",
        "fixed_version": "3.1.3",
        "severity": Severity.HIGH,
        "cwe": "CWE-79",
        "title": "Jinja2 cross-site scripting via non-autoescaped template rendering",
        "description": "Rendering untrusted HTML with jinja2.Template() or Environment(autoescape=False) enables XSS.",
        "affected_symbols": ["jinja2.Template", "jinja2.Environment"],
        "safe_alternatives": ["jinja2.Environment(autoescape=True)", "jinja2.select_autoescape"],
        "condition_rule": "jinja_no_autoescape",
        "recommended_fix": "Enable autoescape=True / select_autoescape() on jinja2.Environment and upgrade jinja2>=3.1.3.",
    },
    {
        "cve_id": "CVE-2021-43818",
        "package": "lxml",
        "import_names": ["lxml"],
        "vulnerable_version_spec": "< 4.9.1",
        "fixed_version": "4.9.1",
        "severity": Severity.HIGH,
        "cwe": "CWE-611",
        "title": "lxml XML external entity (XXE) & HTML cleaner script injection",
        "description": "Parsing XML with lxml.etree without resolve_entities=False exposes external entity resolution.",
        "affected_symbols": ["lxml.etree.fromstring", "lxml.etree.parse", "lxml.etree.XML"],
        "safe_alternatives": ["lxml.etree.XMLParser(resolve_entities=False)", "defusedxml.ElementTree"],
        "condition_rule": "lxml_resolve_entities",
        "recommended_fix": "Pass parser=etree.XMLParser(resolve_entities=False, no_network=True) or use defusedxml.",
    },
    {
        "cve_id": "CVE-2023-32681",
        "package": "requests",
        "import_names": ["requests"],
        "vulnerable_version_spec": "< 2.31.0",
        "fixed_version": "2.31.0",
        "severity": Severity.MEDIUM,
        "cwe": "CWE-295",
        "title": "Requests credential/TLS exposure via disabled certificate verification",
        "description": "Outbound HTTP requests with verify=False bypass TLS certificate validation on sensitive redirects.",
        "affected_symbols": [
            "requests.get",
            "requests.post",
            "requests.put",
            "requests.delete",
            "requests.request",
        ],
        "safe_alternatives": ["requests.get(..., verify=True)"],
        "condition_rule": "requests_insecure_tls",
        "recommended_fix": "Remove verify=False (enforce verify=True) and upgrade requests>=2.31.0.",
    },
    {
        "cve_id": "CVE-2022-29217",
        "package": "pyjwt",
        "import_names": ["jwt"],
        "vulnerable_version_spec": "< 2.4.0",
        "fixed_version": "2.4.0",
        "severity": Severity.CRITICAL,
        "cwe": "CWE-347",
        "title": "PyJWT signature bypass / algorithm confusion in jwt.decode",
        "description": "Calling jwt.decode with verify_signature=False or missing strict algorithms allowlist enables forged tokens.",
        "affected_symbols": ["jwt.decode"],
        "safe_alternatives": ["jwt.decode(..., algorithms=['HS256'])"],
        "condition_rule": "pyjwt_unverified",
        "recommended_fix": "Pass explicit algorithms=['HS256'] and verify signature checks on jwt.decode; upgrade pyjwt>=2.4.0.",
    },
    {
        "cve_id": "CVE-2023-44271",
        "package": "pillow",
        "import_names": ["PIL"],
        "vulnerable_version_spec": "< 10.0.1",
        "fixed_version": "10.0.1",
        "severity": Severity.HIGH,
        "cwe": "CWE-400",
        "title": "Pillow uncontrolled memory allocation in ImageFont.truetype",
        "description": "Rendering untrusted text fonts via PIL.ImageFont triggers excessive memory consumption (DoS).",
        "affected_symbols": ["PIL.ImageFont.truetype", "PIL.ImageDraw.textlength"],
        "safe_alternatives": [],
        "condition_rule": None,
        "recommended_fix": "Upgrade pillow>=10.0.1 or validate font input bounds.",
    },
    {
        "cve_id": "CVE-2023-30640",
        "package": "sqlparse",
        "import_names": ["sqlparse"],
        "vulnerable_version_spec": "< 0.4.4",
        "fixed_version": "0.4.4",
        "severity": Severity.HIGH,
        "cwe": "CWE-1333",
        "title": "sqlparse ReDoS in sqlparse.parse / sqlparse.format comment lexer",
        "description": "Deeply nested SQL comments cause catastrophic backtracking in sqlparse.parse and sqlparse.format.",
        "affected_symbols": ["sqlparse.parse", "sqlparse.format", "sqlparse.split"],
        "safe_alternatives": [],
        "condition_rule": None,
        "recommended_fix": "Upgrade sqlparse>=0.4.4.",
    },
    {
        "cve_id": "CVE-2021-33503",
        "package": "urllib3",
        "import_names": ["urllib3"],
        "vulnerable_version_spec": "< 1.26.5",
        "fixed_version": "1.26.5",
        "severity": Severity.HIGH,
        "cwe": "CWE-1333",
        "title": "urllib3 catastrophic backtracking in parse_url / PoolManager authority parsing",
        "description": "Repeated '@' authority tokens in crafted URLs trigger CPU exhaustion via urllib3.util.parse_url.",
        "affected_symbols": ["urllib3.util.parse_url", "urllib3.PoolManager.request"],
        "safe_alternatives": [],
        "condition_rule": None,
        "recommended_fix": "Upgrade urllib3>=1.26.5.",
    },
    {
        "cve_id": "CVE-2023-23931",
        "package": "cryptography",
        "import_names": ["cryptography"],
        "vulnerable_version_spec": "< 39.0.1",
        "fixed_version": "39.0.1",
        "severity": Severity.HIGH,
        "cwe": "CWE-327",
        "title": "cryptography Cipher.update_into memory corruption / weak cipher usage",
        "description": "Using update_into with immutable buffers or legacy broken primitives exposes memory or cryptographic faults.",
        "affected_symbols": [
            "cryptography.hazmat.primitives.ciphers.CipherContext.update_into",
            "cryptography.hazmat.primitives.hashes.MD5",
        ],
        "safe_alternatives": ["cryptography.hazmat.primitives.hashes.SHA256"],
        "condition_rule": None,
        "recommended_fix": "Replace weak primitives with SHA256 and upgrade cryptography>=39.0.1.",
    },
    {
        "cve_id": "CVE-2022-24302",
        "package": "paramiko",
        "import_names": ["paramiko"],
        "vulnerable_version_spec": "< 2.10.1",
        "fixed_version": "2.10.1",
        "severity": Severity.MEDIUM,
        "cwe": "CWE-362",
        "title": "Paramiko write_private_key_file race condition on key permissions",
        "description": "Generating RSA/Ed25519 key files via paramiko write_private_key_file briefly exposes default umask permissions.",
        "affected_symbols": ["paramiko.RSAKey.write_private_key_file", "paramiko.PKey.write_private_key_file"],
        "safe_alternatives": [],
        "condition_rule": None,
        "recommended_fix": "Upgrade paramiko>=2.10.1.",
    },
]


def normalize_package_name(name: str) -> str:
    """Normalize PyPI package names per PEP 503 for consistent matching."""
    return re.sub(r"[-_.]+", "-", name.strip().lower())


def parse_version_tuple(version: str) -> tuple[int, ...]:
    """Parse numeric dot-separated version prefix for deterministic comparison."""
    nums = re.findall(r"\d+", version)
    return tuple(int(part) for part in nums[:4]) if nums else (0,)


def is_version_affected(installed: str, fixed: str) -> bool:
    """Return True when installed version precedes the advisory fixed version."""
    return parse_version_tuple(installed) < parse_version_tuple(fixed)


def load_sbom(sbom_path: Path) -> list[SbomComponent]:
    """Load components from a CycloneDX JSON SBOM file."""
    data = json.loads(sbom_path.read_text(encoding="utf-8"))
    raw_components = data.get("components", [])
    components: list[SbomComponent] = []
    for item in raw_components:
        name = item.get("name", "")
        version = item.get("version", "0.0.0")
        if not name:
            continue
        components.append(
            SbomComponent(
                name=name,
                version=version,
                purl=item.get("purl", ""),
                direct=bool(item.get("direct", True)),
            )
        )
    return components


def load_advisories(advisories_path: Path | None = None) -> list[AdvisoryEntry]:
    """Load OSV/CVE advisories from JSON file or fallback to builtin catalog."""
    if advisories_path is None:
        return [AdvisoryEntry(**entry) for entry in BUILTIN_ADVISORIES]
    raw = json.loads(advisories_path.read_text(encoding="utf-8"))
    entries = raw.get("advisories", raw) if isinstance(raw, dict) else raw
    return [AdvisoryEntry(**entry) for entry in entries]
