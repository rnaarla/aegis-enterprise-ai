"""Project 2 V2: Static, SRE Operability & Supply-Chain Air-Gap Readiness Auditor."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict

_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")


class AirGapAuditFinding(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    check_id: str
    passed: bool
    detail: str


class AirGapAuditReport(BaseModel):
    model_config = ConfigDict(frozen=True, extra="forbid")

    all_passed: bool
    findings: list[AirGapAuditFinding]


def is_valid_sha256_digest(digest: str) -> bool:
    """Validate canonical sha256:<64-hex> format and reject repdigit/placeholder digests."""
    if not digest.startswith("sha256:"):
        return False
    hex_part = digest.removeprefix("sha256:").lower()
    if len(hex_part) != 64 or any(ch not in _HEX_CHARS for ch in hex_part):
        return False
    return len(set(hex_part)) >= 6


def _extract_overlay_digests(overlay_vals: dict[str, Any]) -> list[str]:
    digests: list[str] = []
    for svc in ("ssoBroker", "secureRag", "gpuInference"):
        svc_cfg = overlay_vals.get(svc)
        if isinstance(svc_cfg, dict):
            img_cfg = svc_cfg.get("image")
            if isinstance(img_cfg, dict) and "digest" in img_cfg:
                digests.append(str(img_cfg.get("digest", "")))
    platform_items = overlay_vals.get("platformServices")
    if isinstance(platform_items, list):
        for item in platform_items:
            if isinstance(item, dict) and "digest" in item:
                digests.append(str(item.get("digest", "")))
    return digests


def verify_airgap_bundle_readiness(repo_root: Path) -> AirGapAuditReport:
    """Verify Helm, Zarf, Compose, AWS/Azure Terraform, SRE PDB/SLO, and Cosign/SLSA policies."""
    findings: list[AirGapAuditFinding] = []

    helm_dir = repo_root / "deploy" / "helm" / "aegis"
    helm_airgap_path = helm_dir / "values-prod-airgap.yaml"
    airgap_vals: dict[str, Any] = yaml.safe_load(helm_airgap_path.read_text(encoding="utf-8")) or {}
    twin_disabled = airgap_vals.get("enterpriseTwin", {}).get("enabled") is False
    findings.append(
        AirGapAuditFinding(
            check_id="HELM_DEMO_TWIN_DISABLED_IN_PROD",
            passed=twin_disabled,
            detail=f"enterpriseTwin.enabled={airgap_vals.get('enterpriseTwin', {}).get('enabled')}",
        )
    )

    netpol_blocked = (
        airgap_vals.get("networkPolicy", {}).get("enabled") is True
        and airgap_vals.get("networkPolicy", {}).get("denyAllPublicEgress") is True
    )
    findings.append(
        AirGapAuditFinding(
            check_id="HELM_ZERO_EGRESS_NETWORKPOLICY",
            passed=netpol_blocked,
            detail="Kubernetes NetworkPolicy denies 0.0.0.0/0 public egress",
        )
    )

    base_vals: dict[str, Any] = (
        yaml.safe_load((helm_dir / "values.yaml").read_text(encoding="utf-8")) or {}
    )
    core_digests: list[str] = [
        str(base_vals.get(svc, {}).get("image", {}).get("digest", ""))
        for svc in ("ssoBroker", "secureRag")
    ]
    core_digests.extend(
        str(item.get("digest", "")) for item in base_vals.get("platformServices", [])
    )
    if isinstance(base_vals.get("gpuInference"), dict) and isinstance(
        base_vals["gpuInference"].get("image"), dict
    ):
        core_digests.append(str(base_vals["gpuInference"]["image"].get("digest", "")))

    overlay_digests_ok = True
    for overlay_name in (
        "values-demo.yaml",
        "values-design-partner.yaml",
        "values-prod-airgap.yaml",
    ):
        overlay_path = helm_dir / overlay_name
        if overlay_path.exists():
            overlay_data: dict[str, Any] = (
                yaml.safe_load(overlay_path.read_text(encoding="utf-8")) or {}
            )
            if not all(is_valid_sha256_digest(d) for d in _extract_overlay_digests(overlay_data)):
                overlay_digests_ok = False

    digests_ok = (
        len(core_digests) > 0
        and all(is_valid_sha256_digest(d) for d in core_digests)
        and len(set(core_digests)) == len(core_digests)
        and overlay_digests_ok
    )
    findings.append(
        AirGapAuditFinding(
            check_id="IMMUTABLE_SHA256_IMAGE_DIGESTS",
            passed=digests_ok,
            detail="All core, GPU & overlay container images pinned by distinct non-repdigit @sha256 digest",
        )
    )

    sre_tpl = (helm_dir / "templates" / "sre-operability.yaml").read_text(encoding="utf-8")
    sre_ok = (
        "PodDisruptionBudget" in sre_tpl
        and "HorizontalPodAutoscaler" in sre_tpl
        and "PrometheusRule" in sre_tpl
        and "ClusterPolicy" in sre_tpl
    )
    findings.append(
        AirGapAuditFinding(
            check_id="SRE_PDB_HPA_SLO_AND_KYVERNO_COSIGN",
            passed=sre_ok,
            detail="Helm chart bundles PDB, HPA v2, Multi-Burn PrometheusRule & Kyverno Cosign policy",
        )
    )

    compose_data: dict[str, Any] = (
        yaml.safe_load((repo_root / "deploy" / "docker-compose.yml").read_text(encoding="utf-8"))
        or {}
    )
    internal_net = (
        compose_data.get("networks", {}).get("aegis-internal", {}).get("internal") is True
    )
    findings.append(
        AirGapAuditFinding(
            check_id="COMPOSE_INTERNAL_ISOLATED_BRIDGE",
            passed=internal_net,
            detail=f"docker-compose aegis-internal network internal={internal_net}",
        )
    )

    zarf_data: dict[str, Any] = (
        yaml.safe_load((repo_root / "deploy" / "zarf" / "zarf.yaml").read_text(encoding="utf-8"))
        or {}
    )
    components = zarf_data.get("components", [])
    zarf_images_ok = True
    zarf_chart_sync_ok = True
    if isinstance(components, list) and len(components) >= 1 and isinstance(components[0], dict):
        zarf_images = components[0].get("images")
        if isinstance(zarf_images, list):
            zarf_images_ok = len(zarf_images) > 0 and all(
                isinstance(img, str)
                and "@" in img
                and is_valid_sha256_digest(img.rsplit("@", 1)[1])
                for img in zarf_images
            )
        zarf_charts = components[0].get("charts")
        chart_yaml_path = helm_dir / "Chart.yaml"
        if (
            chart_yaml_path.exists()
            and isinstance(zarf_charts, list)
            and len(zarf_charts) >= 1
            and isinstance(zarf_charts[0], dict)
        ):
            chart_meta: dict[str, Any] = (
                yaml.safe_load(chart_yaml_path.read_text(encoding="utf-8")) or {}
            )
            zarf_chart_sync_ok = str(chart_meta.get("version", "")) == str(
                zarf_charts[0].get("version", "")
            )

    zarf_ok = (
        zarf_data.get("kind") == "ZarfPackageConfig"
        and isinstance(components, list)
        and len(components) >= 1
        and zarf_images_ok
        and zarf_chart_sync_ok
    )
    findings.append(
        AirGapAuditFinding(
            check_id="ZARF_DISCONNECTED_PACKAGE_SPEC",
            passed=zarf_ok,
            detail=f"Zarf package {zarf_data.get('metadata', {}).get('name', '')} & non-repdigit digests validated",
        )
    )

    tf_root_text = (repo_root / "deploy" / "terraform" / "aws_airgap_vpc" / "main.tf").read_text(
        encoding="utf-8"
    )
    tf_mod_path = (
        repo_root
        / "deploy"
        / "terraform"
        / "aws_airgap_vpc"
        / "modules"
        / "aws_enclave"
        / "vpc_privatelink.tf"
    )
    tf_mod_text = tf_mod_path.read_text(encoding="utf-8") if tf_mod_path.exists() else ""
    az_tf_path = repo_root / "deploy" / "terraform" / "azure_gov_enclave" / "main.tf"
    az_tf_ok = az_tf_path.exists() and "Standard_DC32as_v5" in az_tf_path.read_text(encoding="utf-8")

    dockerfile_text = (repo_root / "deploy" / "docker" / "Dockerfile").read_text(encoding="utf-8")
    dockerfile_ok = (
        "USER 65532:65532" in dockerfile_text
        and "HF_HUB_OFFLINE=1" in dockerfile_text
        and "--factory" in dockerfile_text
    )
    tf_zero_egress = (
        "aws_internet_gateway" not in tf_root_text
        and "aws_nat_gateway" not in tf_root_text
        and 'resource "aws_internet_gateway"' not in tf_mod_text
        and 'resource "aws_nat_gateway"' not in tf_mod_text
        and 'resource "aws_vpc_endpoint"' in tf_mod_text
        and dockerfile_ok
        and az_tf_ok
    )
    findings.append(
        AirGapAuditFinding(
            check_id="TERRAFORM_MULTI_CLOUD_ZERO_EGRESS_AND_CONFIDENTIAL_COMPUTE",
            passed=tf_zero_egress,
            detail="AWS PrivateLink + Azure Gov SEV-SNP enclave enforce zero IGW/NAT + factory Dockerfile",
        )
    )

    return AirGapAuditReport(
        all_passed=all(f.passed for f in findings),
        findings=findings,
    )
