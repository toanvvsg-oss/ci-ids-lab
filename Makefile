CLUSTER_NAME := ci-ids-lab
KUBE_CONTEXT := kind-$(CLUSTER_NAME)
IMAGE        := ci-ids-lab:dev

KIND    := $(shell kind version >/dev/null 2>&1 && echo kind || echo "mise x kind@0.33.0 -- kind")
KUBECTL := $(shell kubectl version --client >/dev/null 2>&1 && echo kubectl || echo "mise x kubectl@1.37.3 -- kubectl")

JOB      ?= benign-build
HARDENED ?= 0
STAGE    ?= pr

.DEFAULT_GOAL := help

.PHONY: help check cluster-up build load deploy up rebuild status logs-falco logs-proxy logs-console run-job alerts reload-rules smoke-test study-guide study-guide-stop down

help: ## Show available targets and service URLs
	@echo "CI/CD Intrusion Detection System (IDS) Glass-Box Lab (kind + Falco + Egress Proxy)"
	@echo ""
	@echo "Targets:"
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "}; {printf "  make %-13s %s\n", $$1, $$2}'
	@echo ""
	@echo "Service URLs (once running):"
	@echo "  IDS Console (Web UI & API): http://localhost:8180"
	@echo "  Attacker C2 (Loot / Drop):  http://localhost:8181/api/loot"

check: ## Verify Docker, kind, kubectl, python3, curl, and kernel BTF
	@echo "==> Checking prerequisites..."
	@docker info >/dev/null 2>&1 || (echo "ERROR: Docker daemon is not running or unreachable." && exit 1)
	@$(KIND) version
	@$(KUBECTL) version --client
	@python3 --version
	@curl --version | head -n 1
	@test -r /sys/kernel/btf/vmlinux && echo "BTF: /sys/kernel/btf/vmlinux present" || (echo "ERROR: /sys/kernel/btf/vmlinux missing (required for Falco modern_ebpf)" && exit 1)

cluster-up: ## Create the local kind cluster if it does not already exist
	@if $(KIND) get clusters 2>/dev/null | grep -qx "$(CLUSTER_NAME)"; then \
		echo "==> kind cluster '$(CLUSTER_NAME)' already exists."; \
	else \
		echo "==> Creating kind cluster '$(CLUSTER_NAME)'..."; \
		$(KIND) create cluster --name "$(CLUSTER_NAME)" --config k8s/kind-config.yaml; \
	fi

build: ## Build the lab services Docker image
	@echo "==> Building Docker image $(IMAGE)..."
	@docker build -t "$(IMAGE)" ./services

load: ## Load the local Docker image into the kind cluster
	@echo "==> Loading $(IMAGE) into kind cluster '$(CLUSTER_NAME)'..."
	@$(KIND) load docker-image "$(IMAGE)" --name "$(CLUSTER_NAME)"

deploy: ## Apply Kubernetes and Falco manifests and wait for readiness
	@echo "==> Applying Kubernetes manifests (context: $(KUBE_CONTEXT))..."
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" apply -f k8s/namespaces.yaml
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" apply -f k8s/ci-services.yaml -f k8s/egress-proxy.yaml -f k8s/ids-console.yaml
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" apply -f k8s/falco/falco-config.yaml -f k8s/falco/ci-ids-rules.yaml -f k8s/falco/daemonset.yaml
	@echo "==> Waiting for deployments and Falco DaemonSet..."
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-system rollout status deploy/ci-services deploy/attacker-c2 --timeout=120s
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids rollout status deploy/egress-proxy deploy/ids-console --timeout=120s
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids rollout status ds/falco --timeout=180s

up: check cluster-up build load deploy ## Full one-command lab setup (cluster + image + deploy)
	@echo ""
	@echo "============================================================"
	@echo " CI/CD IDS Glass-Box Lab is READY!"
	@echo "============================================================"
	@echo " IDS Console (SOC UI) : http://localhost:8180"
	@echo " Attacker C2 Loot API : http://localhost:8181/api/loot"
	@echo ""
	@echo " Start with: labs/00-ci-ids-fundamentals.md"
	@echo " Run a job : make run-job JOB=benign-build"
	@echo " Verify all: make smoke-test"
	@echo "============================================================"

rebuild: build load ## Rebuild image, reload into kind, and restart deployments
	@echo "==> Restarting deployments..."
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-system rollout restart deploy/ci-services deploy/attacker-c2
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids rollout restart deploy/egress-proxy deploy/ids-console
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-system rollout status deploy/ci-services deploy/attacker-c2 --timeout=120s
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids rollout status deploy/egress-proxy deploy/ids-console --timeout=120s

status: ## Show pods across all lab namespaces and HTTP health checks
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" get pods,svc -n ci-ids -o wide
	@echo ""
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" get pods,svc -n ci-system -o wide
	@echo ""
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" get jobs,pods -n ci-runners -o wide
	@echo ""
	@echo "==> HTTP Health Checks:"
	@echo -n "  ids-console (8180): " && curl -sf http://localhost:8180/health && echo ""
	@echo -n "  attacker-c2 (8181): " && curl -sf http://localhost:8181/health && echo ""

logs-falco: ## Stream logs from the Falco eBPF DaemonSet
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids logs -l app.kubernetes.io/name=falco -f --tail=100

logs-proxy: ## Stream logs from the Egress Proxy sensor
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids logs -l app=egress-proxy -f --tail=100

logs-console: ## Stream logs from the IDS Console
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids logs -l app=ids-console -f --tail=100

run-job: ## Launch a CI runner scenario (JOB=benign-build|benign-noisy-build|attack-secret-exfil|attack-reverse-shell|attack-dropper-exec|attack-k8s-recon|attack-obfuscated-exfil|attack-fileless-memfd|attack-supply-chain-pr|attack-dns-exfil|attack-artifact-poisoning HARDENED=0|1 STAGE=pr|release)
	@python3 -c 'import json,sys,urllib.request; hard=(sys.argv[2] in ("1","true","True")); req=urllib.request.Request("http://localhost:8180/api/jobs/run", data=json.dumps({"scenario":sys.argv[1],"hardened":hard,"stage":sys.argv[3]}).encode(), headers={"Content-Type":"application/json"}, method="POST"); print(urllib.request.urlopen(req, timeout=15).read().decode())' "$(JOB)" "$(HARDENED)" "$(STAGE)"

alerts: ## Fetch and pretty-print CI-filtered alerts from IDS Console
	@curl -sf "http://localhost:8180/api/alerts?ci_only=true&limit=20" | python3 -m json.tool

reload-rules: ## Re-apply Falco config/rules and restart Falco DaemonSet
	@echo "==> Applying Falco config & rules..."
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" apply -f k8s/falco/falco-config.yaml -f k8s/falco/ci-ids-rules.yaml
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids rollout restart ds/falco
	@$(KUBECTL) --context "$(KUBE_CONTEXT)" -n ci-ids rollout status ds/falco --timeout=180s

smoke-test: ## Run end-to-end IDS/IPS verification against the live cluster
	@python3 scripts/smoke_test.py

study-guide: ## Serve the mobile study guide on 127.0.0.1:8188 and expose via Tailscale HTTPS
	@if pgrep -f "http.server 8188.*study-guide" >/dev/null 2>&1; then \
		echo "==> Study guide HTTP server already running on 127.0.0.1:8188."; \
	else \
		echo "==> Starting study guide HTTP server on 127.0.0.1:8188..."; \
		nohup python3 -m http.server 8188 --bind 127.0.0.1 --directory study-guide >/tmp/ci-ids-study-guide.log 2>&1 & \
	fi
	@echo "==> Configuring Tailscale Serve (/ci-ids -> http://127.0.0.1:8188)..."
	@tailscale serve --bg --set-path /ci-ids http://127.0.0.1:8188
	@echo "==> Done! Check 'tailscale serve status' for your https://<host>.ts.net/ci-ids URL."

study-guide-stop: ## Stop the mobile study guide HTTP server and disable Tailscale Serve
	@-pkill -f "http.server 8188.*study-guide" 2>/dev/null || true
	@-tailscale serve --https=443 off 2>/dev/null || true
	@echo "==> Study guide server stopped."

down: ## Delete the kind cluster
	@echo "==> Deleting kind cluster '$(CLUSTER_NAME)'..."
	@$(KIND) delete cluster --name "$(CLUSTER_NAME)"
