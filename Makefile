.PHONY: help demo demo-check demo-docker demo-docker-down demo-k8s-gke-local demo-k8s-gke-local-check demo-k8s-gke-local-down sbom sbom-check typecheck typecheck-py typecheck-ts lint test test-unit test-integration test-system test-load test-ts benchmark verify-design-partner gameday-chaos demo-ciso demo-all-12 helm-lint tf-validate verify-all

PYTHON ?= .venv/bin/python
MYPY ?= .venv/bin/mypy
PYTEST ?= $(PYTHON) -m pytest
RUFF ?= $(shell command -v ruff 2>/dev/null || echo /opt/homebrew/bin/ruff)
NODE ?= $(shell command -v node 2>/dev/null || echo /opt/homebrew/bin/node)
TSC ?= $(shell command -v tsc 2>/dev/null || echo /opt/homebrew/lib/node_modules/openclaw/node_modules/.bin/tsc)
HELM ?= $(shell command -v helm 2>/dev/null || echo /opt/homebrew/bin/helm)
TERRAFORM ?= $(shell command -v terraform 2>/dev/null || echo /opt/homebrew/bin/terraform)
PYTHONPATH := packages:services:enterprise:.

help:
	@echo "Aegis Enterprise AI — Open-Core Reference Platform & Design-Partner Enclave"
	@echo "  make demo                  Launch 1-command zero-Docker Guided Buyer Demo (/ui)"
	@echo "  make demo-check            Run in-process FastAPI smoke check for Guided Buyer Demo"
	@echo "  make demo-docker           Boot full-stack Docker demo (pgvector FORCE RLS + Redis + /ui)"
	@echo "  make demo-docker-down      Stop full-stack Docker demo and remove ephemeral volumes"
	@echo "  make typecheck             Run mypy --strict (Python) AND tsc --noEmit (TypeScript)"
	@echo "  make lint                  Run ruff static & Bandit security linter across all Python modules"
	@echo "  make helm-lint             Validate all 4 Helm chart profiles (incl. GPU design-partner)"
	@echo "  make tf-validate           Validate AWS Air-Gap, Azure Gov & AWS Design-Partner Terraform"
	@echo "  make benchmark             Run empirical single-host benchmark suite & emit JSON/Markdown"
	@echo "  make verify-design-partner Boot all 8 Helm services in production mode against Postgres RLS"
	@echo "  make test                  Run all Python tiers (>=95% coverage gate) + TypeScript suite"
	@echo "  make verify-all            Run all static analyzers, IaC validators, smoke gates & tests"

demo:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.start_demo

demo-check:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.start_demo --smoke-check

demo-docker:
	docker compose -f deploy/docker-compose.demo.yml up --build

demo-docker-down:
	docker compose -f deploy/docker-compose.demo.yml down -v

demo-k8s-gke-local:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.run_local_k8s_gke_demo

demo-k8s-gke-local-check:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.run_local_k8s_gke_demo --preflight-only

demo-k8s-gke-local-down:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.run_local_k8s_gke_demo --down

typecheck-py:
	PYTHONPATH=$(PYTHONPATH) $(MYPY) --strict packages services enterprise enterprise_twin benchmarks scripts tests

typecheck-ts:
	$(TSC) --noEmit -p apps/admin_portal/tsconfig.json

typecheck: typecheck-py typecheck-ts

lint:
	$(RUFF) check --cache-dir /tmp/aegis_ruff_cache packages services enterprise enterprise_twin benchmarks scripts tests

helm-lint:
	$(HELM) lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml
	$(HELM) lint --strict deploy/helm/aegis -f deploy/helm/aegis/values-demo.yaml
	$(HELM) lint --strict deploy/helm/aegis -f deploy/helm/aegis/values-prod-airgap.yaml
	$(HELM) lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml -f deploy/helm/aegis/values-design-partner.yaml
	$(HELM) lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml -f deploy/helm/aegis/values-aks.yaml
	$(HELM) lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml -f deploy/helm/aegis/values-gke.yaml
	$(HELM) lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml -f deploy/helm/aegis/values-gke.yaml -f deploy/helm/aegis/values-kind-gke-local.yaml
	$(HELM) lint --strict deploy/helm/aegis -f deploy/helm/aegis/values.yaml -f deploy/helm/aegis/values-prod-airgap.yaml --set chaosGameday.enabled=true --set gpuInference.enabled=true

tf-validate:
	$(TERRAFORM) -chdir=deploy/terraform/aws_airgap_vpc init -backend=false -input=false
	$(TERRAFORM) -chdir=deploy/terraform/aws_airgap_vpc validate
	$(TERRAFORM) -chdir=deploy/terraform/azure_gov_enclave init -backend=false -input=false
	$(TERRAFORM) -chdir=deploy/terraform/azure_gov_enclave validate
	$(TERRAFORM) -chdir=deploy/terraform/design_partner_aws_vpc init -backend=false -input=false
	$(TERRAFORM) -chdir=deploy/terraform/design_partner_aws_vpc validate
	$(TERRAFORM) -chdir=deploy/terraform/design_partner_azure_aks init -backend=false -input=false
	$(TERRAFORM) -chdir=deploy/terraform/design_partner_azure_aks validate
	$(TERRAFORM) -chdir=deploy/terraform/design_partner_gcp_gke init -backend=false -input=false
	$(TERRAFORM) -chdir=deploy/terraform/design_partner_gcp_gke validate

sbom:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.generate_sbom_and_license_report

sbom-check:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.generate_sbom_and_license_report --check

benchmark:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m benchmarks.run_benchmarks

verify-design-partner:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.verify_design_partner_vpc

gameday-chaos:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m scripts.run_vpc_chaos_gameday

test-unit:
	PYTHONPATH=$(PYTHONPATH) $(PYTEST) -v -m unit tests

test-integration:
	PYTHONPATH=$(PYTHONPATH) $(PYTEST) -v -m integration tests

test-system:
	PYTHONPATH=$(PYTHONPATH) $(PYTEST) -v -m system tests

test-load:
	PYTHONPATH=$(PYTHONPATH) $(PYTEST) -v tests/system/test_v2_production_load_and_chaos.py

test-ts:
	$(NODE) apps/admin_portal/src/verify_portal.ts

test: test-ts
	PYTHONPATH=$(PYTHONPATH) $(PYTEST) -v --cov=packages --cov=services --cov=enterprise --cov=enterprise_twin --cov-report=term-missing --cov-fail-under=95 tests

demo-ciso:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m enterprise_twin.demo_runner.run_ciso_pov

demo-all-12:
	PYTHONPATH=$(PYTHONPATH) $(PYTHON) -m enterprise_twin.demo_runner.run_full_12_module_pov

verify-all: typecheck lint sbom-check helm-lint tf-validate verify-design-partner gameday-chaos test
