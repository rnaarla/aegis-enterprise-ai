"""Zero-Dollar ($0.00) Local Kubernetes GKE-Parity Enclave Runner (`kind` / `minikube`).

Deploys the real Aegis Helm chart (`deploy/helm/aegis`) with the `values-gke.yaml` +
`values-kind-gke-local.yaml` overlays into an isolated local Kubernetes cluster
(`aegis-gke-local`), backed by in-cluster PostgreSQL 17 (`FORCE ROW LEVEL SECURITY`
under `NOBYPASSRLS` `aegis_service_user`), `valkey/valkey:8.0-alpine` (`noeviction`),
and an in-cluster OIDC JWKS endpoint.

Safety Invariant:
  Every `kubectl` and `helm` invocation explicitly pins `--context` / `--kube-context`
  to the local cluster (`kind-aegis-gke-local` or `aegis-gke-local`), guaranteeing zero
  mutation of any external AWS EKS / GCP GKE / Azure AKS context in `~/.kube/config`.
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, cast

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
HELM_CHART_DIR = REPO_ROOT / "deploy" / "helm" / "aegis"
CLUSTER_NAME = "aegis-gke-local"
NAMESPACE = "aegis-system"
LOCAL_IMAGE = "aegis-prod-runtime:local"

BACKING_INFRA_MANIFEST_TEMPLATE = """\
apiVersion: v1
kind: ConfigMap
metadata:
  name: postgres-rls-init-sql
  namespace: aegis-system
data:
  001_rls_schema.sql: |
{rls_sql_indented}
  002_init_non_superuser.sql: |
{non_superuser_sql_indented}
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: postgres-rls
  namespace: aegis-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: postgres-rls
  template:
    metadata:
      labels:
        app: postgres-rls
    spec:
      containers:
        - name: postgres
          image: pgvector/pgvector:pg17
          env:
            - name: POSTGRES_USER
              value: "aegis_migrator"
            - name: POSTGRES_PASSWORD
              value: "aegis_gke_local_migrator_pwd"
            - name: AEGIS_SERVICE_DB_PASSWORD
              value: "aegis_gke_local_rls_pwd"
            - name: POSTGRES_DB
              value: "aegis"
          ports:
            - containerPort: 5432
          volumeMounts:
            - name: init-sql
              mountPath: /docker-entrypoint-initdb.d
              readOnly: true
          readinessProbe:
            exec:
              command: ["pg_isready", "-U", "aegis_migrator", "-d", "aegis"]
            periodSeconds: 5
      volumes:
        - name: init-sql
          configMap:
            name: postgres-rls-init-sql
---
apiVersion: v1
kind: Service
metadata:
  name: postgres-rls
  namespace: aegis-system
spec:
  selector:
    app: postgres-rls
  ports:
    - port: 5432
      targetPort: 5432
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: valkey-revocation
  namespace: aegis-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: valkey-revocation
  template:
    metadata:
      labels:
        app: valkey-revocation
    spec:
      containers:
        - name: valkey
          image: valkey/valkey:8.0-alpine
          args: ["--appendonly", "yes", "--maxmemory-policy", "noeviction"]
          ports:
            - containerPort: 6379
          readinessProbe:
            exec:
              command: ["valkey-cli", "ping"]
            periodSeconds: 5
---
apiVersion: v1
kind: Service
metadata:
  name: valkey-revocation
  namespace: aegis-system
spec:
  selector:
    app: valkey-revocation
  ports:
    - port: 6379
      targetPort: 6379
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: oidc-jwks-stub
  namespace: aegis-system
spec:
  replicas: 1
  selector:
    matchLabels:
      app: oidc-jwks-stub
  template:
    metadata:
      labels:
        app: oidc-jwks-stub
    spec:
      containers:
        - name: jwks
          image: aegis-prod-runtime:local
          imagePullPolicy: Never
          command:
            - "python"
            - "-c"
            - |
              import http.server, json
              from aegis_core.crypto import SigningKeyRing
              ring = SigningKeyRing.generate()
              body = json.dumps(ring.public_jwks()).encode()
              class H(http.server.BaseHTTPRequestHandler):
                  def do_GET(self):
                      self.send_response(200)
                      self.send_header("Content-Type", "application/json")
                      self.end_headers()
                      self.wfile.write(body)
                  def log_message(self, *args): pass
              http.server.HTTPServer(("0.0.0.0", 8080), H).serve_forever()
          ports:
            - containerPort: 8080
---
apiVersion: v1
kind: Service
metadata:
  name: oidc-jwks-stub
  namespace: aegis-system
spec:
  selector:
    app: oidc-jwks-stub
  ports:
    - port: 8080
      targetPort: 8080
"""


def _indent_block(text: str, spaces: int = 4) -> str:
    pad = " " * spaces
    return "\n".join(f"{pad}{line}" if line else "" for line in text.splitlines())


def build_backing_infra_manifest() -> str:
    """Render in-cluster PostgreSQL 17 FORCE RLS + Valkey 8.0 + OIDC JWKS YAML."""
    rls_sql = (REPO_ROOT / "services" / "secure_rag_engine" / "sql" / "001_rls_schema.sql").read_text(
        encoding="utf-8"
    )
    non_super_sql = (REPO_ROOT / "deploy" / "docker" / "init-non-superuser.sql").read_text(
        encoding="utf-8"
    )
    return BACKING_INFRA_MANIFEST_TEMPLATE.format(
        rls_sql_indented=_indent_block(rls_sql, 4),
        non_superuser_sql_indented=_indent_block(non_super_sql, 4),
    )


def verify_gke_parity_manifests(helm_bin: str) -> dict[str, Any]:
    """Lint and statically verify rendered GKE + kind/minikube parity manifests ($0, zero daemon)."""
    overlay_args = [
        "-f",
        str(HELM_CHART_DIR / "values.yaml"),
        "-f",
        str(HELM_CHART_DIR / "values-gke.yaml"),
        "-f",
        str(HELM_CHART_DIR / "values-kind-gke-local.yaml"),
    ]
    lint_proc = subprocess.run(
        [helm_bin, "lint", "--strict", str(HELM_CHART_DIR), *overlay_args],
        capture_output=True,
        text=True,
        check=False,
    )
    if lint_proc.returncode != 0:
        raise RuntimeError(f"helm lint failed:\n{lint_proc.stdout}\n{lint_proc.stderr}")

    tpl_proc = subprocess.run(
        [helm_bin, "template", "aegis", str(HELM_CHART_DIR), "--namespace", NAMESPACE, *overlay_args],
        capture_output=True,
        text=True,
        check=False,
    )
    if tpl_proc.returncode != 0:
        raise RuntimeError(f"helm template failed:\n{tpl_proc.stderr}")

    docs = [
        cast(dict[str, Any], d)
        for d in yaml.safe_load_all(tpl_proc.stdout)
        if isinstance(d, dict)
    ]
    deployments = [d for d in docs if d.get("kind") == "Deployment"]
    service_accounts = [d for d in docs if d.get("kind") == "ServiceAccount"]
    netpols = [d for d in docs if d.get("kind") == "NetworkPolicy"]
    pdbs = [d for d in docs if d.get("kind") == "PodDisruptionBudget"]

    if len(deployments) != 8:
        raise RuntimeError(f"Expected 8 Aegis Deployments in GKE-local overlay, got {len(deployments)}")
    if len(netpols) < 1 or len(pdbs) != 8:
        raise RuntimeError(f"Expected >=1 NetworkPolicy and 8 PDBs, got netpol={len(netpols)}, pdb={len(pdbs)}")

    wi_annotations = [
        cast(dict[str, Any], sa.get("metadata", {})).get("annotations", {}).get("iam.gke.io/gcp-service-account")
        for sa in service_accounts
    ]
    wi_count = sum(1 for val in wi_annotations if isinstance(val, str) and val.endswith(".iam.gserviceaccount.com"))
    if wi_count < 4:
        raise RuntimeError(f"Expected >=4 GKE Workload Identity ServiceAccount annotations, got {wi_count}")

    for dep in deployments:
        pod_spec = cast(dict[str, Any], dep["spec"]["template"]["spec"])
        if pod_spec.get("securityContext", {}).get("runAsUser") != 65532:
            raise RuntimeError(f"Deployment {dep['metadata']['name']} missing rootless UID 65532")
        container = cast(dict[str, Any], pod_spec["containers"][0])
        if container.get("image") != LOCAL_IMAGE:
            raise RuntimeError(f"Unexpected local image {container.get('image')!r}")
        env_map = {str(e["name"]): str(e.get("value", "")) for e in container.get("env", []) if "value" in e}
        if env_map.get("AEGIS_DEMO_TWIN_ENABLED") != "false":
            raise RuntimeError("Production GKE-parity pods must set AEGIS_DEMO_TWIN_ENABLED=false")

    backing_docs = [d for d in yaml.safe_load_all(build_backing_infra_manifest()) if isinstance(d, dict)]
    if len(backing_docs) != 7:
        raise RuntimeError(f"Expected 7 backing K8s objects (PG17 RLS + Valkey 8 + JWKS), got {len(backing_docs)}")

    return {
        "deployments": len(deployments),
        "gke_workload_identity_bindings": wi_count,
        "network_policies": len(netpols),
        "pod_disruption_budgets": len(pdbs),
        "backing_objects": len(backing_docs),
    }


def _detect_cluster_engine() -> tuple[str, str, str]:
    kind_bin = shutil.which("kind")
    if kind_bin:
        return ("kind", kind_bin, f"kind-{CLUSTER_NAME}")
    minikube_bin = shutil.which("minikube") or "/opt/homebrew/bin/minikube"
    if Path(minikube_bin).is_file():
        return ("minikube", minikube_bin, CLUSTER_NAME)
    raise RuntimeError("Neither `kind` nor `minikube` found. Install via `brew install kind`.")


def _run_checked(cmd: list[str], *, input_text: str | None = None) -> None:
    proc = subprocess.run(cmd, input=input_text, text=True, check=False)
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed (exit {proc.returncode}): {' '.join(cmd)}")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Zero-dollar local Kubernetes GKE-parity demo")
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--preflight-only", action="store_true", help="Verify Helm GKE-parity manifests without Docker")
    mode.add_argument("--down", action="store_true", help="Delete isolated local aegis-gke-local cluster")
    args = parser.parse_args(argv)

    helm_bin = shutil.which("helm") or "/opt/homebrew/bin/helm"
    summary = verify_gke_parity_manifests(helm_bin)
    print(f"[preflight] GKE-parity manifests verified: {summary}")
    if args.preflight_only:
        return 0

    engine, engine_bin, kube_ctx = _detect_cluster_engine()
    if args.down:
        if engine == "kind":
            _run_checked([engine_bin, "delete", "cluster", "--name", CLUSTER_NAME])
        else:
            _run_checked([engine_bin, "delete", "-p", CLUSTER_NAME])
        print(f"[down] Deleted isolated {engine} cluster {CLUSTER_NAME!r} ($0.00).")
        return 0

    docker_bin = shutil.which("docker") or "/opt/homebrew/bin/docker"
    kubectl_bin = shutil.which("kubectl") or "/opt/homebrew/bin/kubectl"
    if subprocess.run([docker_bin, "info"], capture_output=True, check=False).returncode != 0:
        print("Docker daemon is not running. Start Docker Desktop (`open -a Docker`) and re-run.", file=sys.stderr)
        return 1

    print(f"[1/4] Building rootless UID 65532 prod-runtime image ({LOCAL_IMAGE})...")
    _run_checked(
        [
            docker_bin,
            "build",
            "--target",
            "prod-runtime",
            "-t",
            LOCAL_IMAGE,
            "-f",
            "deploy/docker/Dockerfile",
            ".",
        ]
    )

    print(f"[2/4] Ensuring isolated {engine} cluster {CLUSTER_NAME!r} (pinned context {kube_ctx!r})...")
    if engine == "kind":
        clusters = subprocess.run(
            [engine_bin, "get", "clusters"],
            capture_output=True,
            text=True,
            check=False,
        ).stdout.splitlines()
        if CLUSTER_NAME not in clusters:
            _run_checked([engine_bin, "create", "cluster", "--name", CLUSTER_NAME])
        _run_checked([engine_bin, "load", "docker-image", LOCAL_IMAGE, "--name", CLUSTER_NAME])
    else:
        _run_checked([engine_bin, "start", "-p", CLUSTER_NAME, "--driver=docker", "--keep-context=true"])
        _run_checked([engine_bin, "-p", CLUSTER_NAME, "image", "load", LOCAL_IMAGE])

    print(f"[3/4] Deploying PostgreSQL 17 FORCE RLS + Valkey 8.0 + OIDC JWKS into {NAMESPACE}...")
    ns_exists = (
        subprocess.run(
            [kubectl_bin, "--context", kube_ctx, "get", "ns", NAMESPACE],
            capture_output=True,
            check=False,
        ).returncode
        == 0
    )
    if not ns_exists:
        _run_checked([kubectl_bin, "--context", kube_ctx, "create", "namespace", NAMESPACE])
    _run_checked([kubectl_bin, "--context", kube_ctx, "apply", "-f", "-"], input_text=build_backing_infra_manifest())
    _run_checked(
        [
            kubectl_bin,
            "--context",
            kube_ctx,
            "-n",
            NAMESPACE,
            "rollout",
            "status",
            "deploy/postgres-rls",
            "--timeout=120s",
        ]
    )
    _run_checked(
        [
            kubectl_bin,
            "--context",
            kube_ctx,
            "-n",
            NAMESPACE,
            "rollout",
            "status",
            "deploy/valkey-revocation",
            "--timeout=90s",
        ]
    )

    print("[4/4] Installing Aegis 8-service GKE-parity Helm chart...")
    _run_checked(
        [
            helm_bin, "upgrade", "--install", "aegis", str(HELM_CHART_DIR),
            "--kube-context", kube_ctx, "--namespace", NAMESPACE,
            "-f", str(HELM_CHART_DIR / "values.yaml"),
            "-f", str(HELM_CHART_DIR / "values-gke.yaml"),
            "-f", str(HELM_CHART_DIR / "values-kind-gke-local.yaml"),
            "--wait", "--timeout", "180s",
        ]
    )
    _run_checked([kubectl_bin, "--context", kube_ctx, "-n", NAMESPACE, "get", "pods,svc,pdb,netpol"])
    print("\nGKE-parity Kubernetes enclave is LIVE at $0.00! Tear down anytime via: make demo-k8s-gke-local-down")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
