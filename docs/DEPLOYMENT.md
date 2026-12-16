# IMS Copilot — Enterprise Deployment Guide

## 1. Prerequisites

| Component | Minimum | Enterprise (100 GB PCAP / 100 Users) |
|---|---|---|
| Docker / Container Runtime | Docker 24+ & Compose v2 | Kubernetes 1.28+ or OpenShift 4.14+ |
| Storage for `/data/captures` | 100 GB local volume | 1 TB+ ReadWriteMany (RWX) CephFS / NFS / EFS |
| PostgreSQL | 16 (2 vCPU, 4 GB RAM) | 16 HA (8 vCPU, 32 GB RAM, NVMe) |
| Elasticsearch | 8.15+ (2 GB Heap) | 8.15+ 3-node cluster (8 GB Heap each) |
| Celery TShark Workers | 1 worker (4 concurrency) | HPA 2–16 pods (4 vCPU, 4 GB RAM each) |

---

## 2. Local / Lab Deployment (Docker Compose)

```bash
# 1. Start PostgreSQL, Redis, Elasticsearch, FastAPI, Celery Worker, and Next.js UI
docker compose up -d --build

# 2. Verify health
curl http://localhost:8000/api/v1/health
```

- Web Console: `http://localhost:3000`
- Swagger API Docs: `http://localhost:8000/docs`

### Optional External LLM for AI Copilot
By default, `IMS_COPILOT_LLM_PROVIDER=deterministic` runs 100% air-gapped using evidence-grounded telecom synthesis. To layer an OpenAI-compatible or local Ollama/vLLM model on top:
```bash
export IMS_COPILOT_LLM_PROVIDER=openai
export IMS_COPILOT_LLM_API_BASE=https://api.openai.com/v1
export IMS_COPILOT_LLM_API_KEY=sk-...
export IMS_COPILOT_LLM_MODEL=gpt-4o-mini
```

---

## 3. Kubernetes Deployment

```bash
# 1. Build and push container images
docker build -f deploy/docker/Dockerfile.backend -t ims-copilot/backend:1.0.0 .
docker build -f deploy/docker/Dockerfile.frontend -t ims-copilot/frontend:1.0.0 .

# 2. Apply Kustomize bundle (update StorageClass for RWX PVC & Secret passwords first)
kubectl apply -k deploy/k8s/

# 3. Initialize PostgreSQL schema on first boot
kubectl exec -n ims-copilot sts/postgres -- psql -U imscopilot -d imscopilot -f /path/to/schema.sql
```

---

## 4. Red Hat OpenShift Deployment (OCP 4.x)

All Docker images run as **non-root UID 1001 with group 0 permissions**, compliant with OpenShift's `restricted-v2` Security Context Constraint (SCC):

```bash
oc new-project ims-copilot
oc apply -f deploy/k8s/00-base.yaml
oc apply -f deploy/k8s/10-data-stores.yaml
oc apply -f deploy/openshift/openshift-all.yaml
oc get routes -n ims-copilot
```

---

## 5. Running Automated Tests

```bash
cd backend
pip install -e ".[dev]"
pytest -v
```

For frontend typechecking & production lint:
```bash
cd frontend
npm ci
npm run typecheck
npm run lint
```
