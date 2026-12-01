"""Deterministic CycloneDX 1.5 SBOM and License Compliance Gate Generator.

Parses pinned Python (`requirements.lock` + `importlib.metadata`) and TypeScript
(`apps/admin_portal/package-lock.json`) dependencies using strictly Python stdlib.
Emits `aegis-cyclonedx-1.5.sbom.json` and `license-compliance-report.json`, and
enforces a fail-closed ban on strong/network copyleft (`AGPL`, `SSPL`, `GPL`).
"""

from __future__ import annotations

import argparse
import importlib.metadata as importlib_metadata
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

PROJECT_NAME = "aegis-enterprise-ai"
PROJECT_VERSION = "0.3.0"
CYCLONEDX_FILENAME = "aegis-cyclonedx-1.5.sbom.json"
LICENSE_REPORT_FILENAME = "license-compliance-report.json"

REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_LOCKFILE = REPO_ROOT / "requirements.lock"
DEFAULT_NPM_LOCKFILE = REPO_ROOT / "apps" / "admin_portal" / "package-lock.json"
DEFAULT_OUTPUT_DIR = REPO_ROOT / "sbom"

CATEGORY_PERMISSIVE = "PERMISSIVE_APPROVED"
CATEGORY_WEAK_COPYLEFT = "WEAK_COPYLEFT_DYNAMIC_LINK_SAFE"
CATEGORY_STRONG_COPYLEFT = "STRONG_NETWORK_COPYLEFT_FORBIDDEN"
CATEGORY_UNKNOWN = "UNKNOWN_UNAPPROVED"

PERMISSIVE_SPDX: frozenset[str] = frozenset(
    {
        "0BSD", "Apache-2.0", "BSD-2-Clause", "BSD-3-Clause", "CC0-1.0",
        "ISC", "MIT", "PSF-2.0", "Python-2.0", "Unlicense", "Zlib",
    }
)
WEAK_COPYLEFT_SPDX: frozenset[str] = frozenset(
    {"EPL-2.0", "LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0", "LGPL-3.0-only", "LGPL-3.0-or-later", "MPL-2.0"}
)
FORBIDDEN_FAMILIES: list[str] = [
    "AGPL", "SSPL", "GPL-2.0-only", "GPL-3.0-only", "BUSL", "EUPL", "CPAL", "OSL",
]
LICENSE_ALIASES: dict[str, str] = {
    "3-clause bsd license": "BSD-3-Clause", "bsd": "BSD-3-Clause", "bsd license": "BSD-3-Clause",
    "bsd-2-clause": "BSD-2-Clause", "bsd-3-clause": "BSD-3-Clause",
    "apache 2.0": "Apache-2.0", "apache license 2.0": "Apache-2.0",
    "apache software license": "Apache-2.0", "apache-2.0": "Apache-2.0",
    "isc": "ISC", "isc license (iscl)": "ISC", "lgpl-3.0": "LGPL-3.0-only", "lgpl-3.0-only": "LGPL-3.0-only",
    "mit": "MIT", "mit license": "MIT", "mozilla public license 2.0 (mpl 2.0)": "MPL-2.0", "mpl-2.0": "MPL-2.0",
    "psf-2.0": "PSF-2.0", "python software foundation license": "PSF-2.0",
}
CLASSIFIER_TO_SPDX: tuple[tuple[str, str], ...] = (
    ("GNU Affero General Public License", "AGPL-3.0-only"), ("Server Side Public License", "SSPL-1.0"),
    ("GNU Lesser General Public License v3", "LGPL-3.0-only"),
    ("GNU Lesser General Public License v2", "LGPL-2.1-or-later"),
    ("GNU General Public License v3", "GPL-3.0-only"), ("GNU General Public License v2", "GPL-2.0-only"),
    ("Mozilla Public License 2.0", "MPL-2.0"), ("Apache Software License", "Apache-2.0"),
    ("MIT License", "MIT"), ("BSD License", "BSD-3-Clause"),
    ("Python Software Foundation License", "PSF-2.0"), ("ISC License", "ISC"),
)

_STANDALONE_GPL_RE = re.compile(r"(?<![A-Z])GPL")
_SPDX_SPLIT_RE = re.compile(r"\s+(?:AND|OR)\s+")


@dataclass(frozen=True)
class DependencyComponent:
    """Normalized third-party software dependency record."""

    ecosystem: str
    name: str
    version: str
    purl: str
    license_spdx: str
    category: str
    metadata_source: str


def normalize_license_string(raw: str) -> str:
    """Normalize common PyPI/npm license strings into canonical SPDX identifiers."""
    cleaned = " ".join(raw.strip().splitlines()[:1]).strip()
    return LICENSE_ALIASES.get(cleaned.lower(), cleaned) if cleaned else "UNKNOWN"


def classify_spdx_expression(spdx_expr: str) -> str:
    """Classify an SPDX identifier or compound expression under Aegis policy."""
    stripped = spdx_expr.strip()
    if not stripped or stripped.upper() == "UNKNOWN":
        return CATEGORY_UNKNOWN
    tokens = [
        normalize_license_string(tok)
        for tok in _SPDX_SPLIT_RE.split(stripped.replace("(", "").replace(")", ""))
        if tok.strip()
    ]
    if not tokens:
        return CATEGORY_UNKNOWN

    has_weak = False
    for token in tokens:
        upper = token.upper()
        if (
            "AGPL" in upper or "SSPL" in upper
            or upper.startswith(("BUSL", "BSL-1.1", "EUPL", "CPAL", "OSL"))
            or _STANDALONE_GPL_RE.search(upper) is not None
        ):
            return CATEGORY_STRONG_COPYLEFT
        if token in WEAK_COPYLEFT_SPDX:
            has_weak = True
        elif token not in PERMISSIVE_SPDX:
            return CATEGORY_UNKNOWN
    return CATEGORY_WEAK_COPYLEFT if has_weak else CATEGORY_PERMISSIVE


def _extract_pypi_license(meta: importlib_metadata.PackageMetadata) -> tuple[str, str]:
    expr = (meta.get("License-Expression") or "").strip()
    if expr and expr.upper() != "UNKNOWN":
        return normalize_license_string(expr), "License-Expression"

    lic = (meta.get("License") or "").strip()
    first_line = lic.splitlines()[0].strip() if lic else ""
    if first_line and len(first_line) <= 64 and first_line.upper() != "UNKNOWN":
        normalized = normalize_license_string(first_line)
        if classify_spdx_expression(normalized) != CATEGORY_UNKNOWN:
            return normalized, "License"

    for cls_line in meta.get_all("Classifier") or []:
        if cls_line.startswith("License ::"):
            for needle, spdx_id in CLASSIFIER_TO_SPDX:
                if needle in cls_line:
                    return spdx_id, "Classifier"
    if first_line and len(first_line) <= 64:
        return normalize_license_string(first_line), "License"
    return "UNKNOWN", "unresolved"


def collect_python_components(lockfile: Path = DEFAULT_LOCKFILE) -> list[DependencyComponent]:
    """Read `requirements.lock` and resolve installed package license metadata."""
    components: list[DependencyComponent] = []
    for raw_line in lockfile.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if "==" not in line:
            raise ValueError(f"Unpinned requirement in {lockfile}: {line!r}")
        pkg_raw, version = line.split("==", 1)
        name, ver = re.sub(r"[-_.]+", "-", pkg_raw.strip()).lower(), version.strip()
        spdx_id, source = _extract_pypi_license(importlib_metadata.distribution(name).metadata)
        purl, cat = f"pkg:pypi/{name}@{ver}", classify_spdx_expression(spdx_id)
        components.append(DependencyComponent("pypi", name, ver, purl, spdx_id, cat, source))
    return components


def collect_npm_components(package_lock: Path = DEFAULT_NPM_LOCKFILE) -> list[DependencyComponent]:
    """Read `package-lock.json` v3 `packages` entries for npm dependencies."""
    packages_map = json.loads(package_lock.read_text(encoding="utf-8")).get("packages", {})
    if not isinstance(packages_map, dict):
        raise ValueError(f"Invalid packages map in {package_lock}")
    components: list[DependencyComponent] = []
    for pkg_path, info in sorted(packages_map.items()):
        if not pkg_path or "node_modules/" not in pkg_path or not isinstance(info, dict):
            continue
        pkg_name = str(info.get("name") or pkg_path.split("node_modules/")[-1])
        ver = str(info.get("version") or "").strip()
        spdx_id = normalize_license_string(str(info.get("license") or "UNKNOWN"))
        purl = f"pkg:npm/{'%40' + pkg_name[1:] if pkg_name.startswith('@') else pkg_name}@{ver}"
        cat = classify_spdx_expression(spdx_id)
        components.append(DependencyComponent("npm", pkg_name, ver, purl, spdx_id, cat, "package-lock.json"))
    return components


def _extract_component_fields(item: DependencyComponent | Mapping[str, Any]) -> tuple[str, str, str]:
    if isinstance(item, DependencyComponent):
        return item.name, item.version, item.license_spdx
    name, version = str(item.get("name", "unknown")), str(item.get("version", "0.0.0"))
    if isinstance(item.get("license"), str) and str(item["license"]).strip():
        return name, version, normalize_license_string(str(item["license"]))
    licenses_list = item.get("licenses")
    if isinstance(licenses_list, list) and licenses_list and isinstance(licenses_list[0], Mapping):
        first = licenses_list[0]
        if isinstance(first.get("expression"), str):
            return name, version, normalize_license_string(first["expression"])
        lic_obj = first.get("license")
        if isinstance(lic_obj, Mapping) and isinstance(lic_obj.get("id") or lic_obj.get("name"), str):
            return name, version, normalize_license_string(str(lic_obj.get("id") or lic_obj.get("name")))
    return name, version, "UNKNOWN"


def assert_no_copyleft_contamination(components: Sequence[DependencyComponent | Mapping[str, Any]]) -> None:
    """Raise `PermissionError` if any component uses strong/network copyleft or unknown licensing."""
    violations: list[str] = []
    for item in components:
        name, version, spdx_id = _extract_component_fields(item)
        category = item.category if isinstance(item, DependencyComponent) else classify_spdx_expression(spdx_id)
        if category in (CATEGORY_STRONG_COPYLEFT, CATEGORY_UNKNOWN):
            violations.append(f"{name}=={version} ({spdx_id} -> {category})")
    if violations:
        msg = f"Supply-chain license gate blocked forbidden/unapproved packages: {', '.join(violations)}"
        raise PermissionError(msg)


def build_cyclonedx_sbom(components: Sequence[DependencyComponent]) -> dict[str, Any]:
    """Build deterministic CycloneDX 1.5 JSON structure."""
    ordered = sorted(components, key=lambda c: c.purl)
    cdx_components: list[dict[str, Any]] = []
    for comp in ordered:
        is_compound = " AND " in comp.license_spdx or " OR " in comp.license_spdx
        lic_entry: dict[str, Any] = (
            {"expression": comp.license_spdx} if is_compound else {"license": {"id": comp.license_spdx}}
        )
        props = [
            {"name": "aegis:ecosystem", "value": comp.ecosystem},
            {"name": "aegis:license_normalized", "value": comp.license_spdx},
            {"name": "aegis:license_category", "value": comp.category},
        ]
        cdx_components.append(
            {
                "type": "library", "bom-ref": comp.purl, "name": comp.name,
                "version": comp.version, "purl": comp.purl, "licenses": [lic_entry], "properties": props,
            }
        )
    root_purl = f"pkg:generic/{PROJECT_NAME}@{PROJECT_VERSION}"
    tool_entry = {"type": "application", "name": "aegis-sbom-generator", "version": PROJECT_VERSION}
    root_comp = {
        "type": "application", "bom-ref": root_purl, "name": PROJECT_NAME,
        "version": PROJECT_VERSION, "purl": root_purl, "licenses": [{"license": {"id": "Apache-2.0"}}],
    }
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.5", "version": 1,
        "metadata": {"tools": {"components": [tool_entry]}, "component": root_comp},
        "components": cdx_components,
    }


def build_license_compliance_report(components: Sequence[DependencyComponent]) -> dict[str, Any]:
    """Build deterministic license classification and policy attestation report."""
    assert_no_copyleft_contamination(components)
    ordered = sorted(components, key=lambda c: c.purl)
    cats = (CATEGORY_PERMISSIVE, CATEGORY_WEAK_COPYLEFT, CATEGORY_STRONG_COPYLEFT, CATEGORY_UNKNOWN)
    counts = {cat: sum(1 for c in ordered if c.category == cat) for cat in cats}
    rows = [
        {
            "ecosystem": c.ecosystem, "name": c.name, "version": c.version, "purl": c.purl,
            "license": c.license_spdx, "category": c.category,
            "linking_mode": "dynamic_import_unmodified", "metadata_source": c.metadata_source,
        }
        for c in ordered
    ]
    return {
        "schema_version": "1.0",
        "project": {
            "name": PROJECT_NAME, "version": PROJECT_VERSION, "core_license": "Apache-2.0",
            "enterprise_extension_license": "Commercial (enterprise/LICENSE.ENTERPRISE)",
        },
        "policy": {
            "status": "COMPLIANT", "zero_strong_copyleft_verified": True,
            "permissive_approved_spdx": sorted(PERMISSIVE_SPDX),
            "weak_copyleft_dynamic_link_safe_spdx": sorted(WEAK_COPYLEFT_SPDX),
            "forbidden_copyleft_families": list(FORBIDDEN_FAMILIES),
        },
        "summary": {
            "total_components": len(ordered),
            "pypi_components": sum(1 for c in ordered if c.ecosystem == "pypi"),
            "npm_components": sum(1 for c in ordered if c.ecosystem == "npm"),
            "by_category": counts,
        },
        "components": rows,
    }


def main(argv: Sequence[str] | None = None) -> int:
    """CLI entrypoint supporting deterministic generation and `--check` drift gating."""
    parser = argparse.ArgumentParser(description="Generate or verify Aegis CycloneDX 1.5 SBOM and license report.")
    parser.add_argument("--output-dir", default=str(DEFAULT_OUTPUT_DIR), help="Output directory for SBOM JSON files.")
    parser.add_argument("--check", action="store_true", help="Verify existing JSON artifacts match fresh generation.")
    args = parser.parse_args(list(argv) if argv is not None else None)

    components = sorted([*collect_python_components(), *collect_npm_components()], key=lambda c: c.purl)
    assert_no_copyleft_contamination(components)
    sbom_json = json.dumps(build_cyclonedx_sbom(components), indent=2) + "\n"
    report_json = json.dumps(build_license_compliance_report(components), indent=2) + "\n"

    out_dir = Path(args.output_dir)
    sbom_path, report_path = out_dir / CYCLONEDX_FILENAME, out_dir / LICENSE_REPORT_FILENAME
    if args.check:
        if not sbom_path.is_file() or not report_path.is_file():
            sys.stderr.write(f"Missing SBOM artifacts in {out_dir}\n")
            return 1
        if sbom_path.read_text(encoding="utf-8") != sbom_json or report_path.read_text(encoding="utf-8") != report_json:
            sys.stderr.write("SBOM or license compliance report is out of sync with lockfiles.\n")
            return 1
        sys.stdout.write(f"Verified {len(components)} components in {out_dir} (0 strong copyleft).\n")
        return 0

    out_dir.mkdir(parents=True, exist_ok=True)
    sbom_path.write_text(sbom_json, encoding="utf-8")
    report_path.write_text(report_json, encoding="utf-8")
    sys.stdout.write(f"Generated {sbom_path} and {report_path} ({len(components)} components).\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
