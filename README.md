# vijayshark

A browser-based analyser for IMS captures (SIP, Diameter and related protocols). The app is in `web-app/index.html` and needs no Docker.

## Run it

- **Analyse a capture file:** open `web-app/index.html` in a browser and import a `.pcap`, `.pcapng` or `.cap` file.
- **Live capture (Windows):** install Python 3.10 or later, double-click `launch-vijayshark.bat`, then use http://127.0.0.1:8766. Wireshark/TShark is used if installed; without it, run the launcher as Administrator.

## How calls are counted

- SIP messages that share a `Call-ID` or a `sip.icid_value` (from `P-Charging-Vector`) form one call, so B2BUA legs are counted once. Legs without a shared ID are also joined when From and To match on the last 5 digits and the second `INVITE` arrives while the first is still being set up (within 32 seconds).
- The From → To summary matches numbers on their **last 5 digits**. Two subscribers with the same last 5 digits share a row. Prefixed forms of one number (same last 10 digits) are shown once; different numbers are all listed.
- From and To come from the first initial `INVITE`.
- A call with a successful answer stays `SUCCESS` even if a later re-`INVITE` is rejected.
- Each negative response code is counted once per call and method.

## Known limits

- Two real calls between the same numbers that are set up at the same moment are counted as one.
- TCP streams are not reassembled: only the first SIP message in each TCP segment is read.

---

The rest of this file describes the separate server platform (`backend/`, `frontend/`, `deploy/`). The call-counting rules above apply to the web app only.

# IMS Copilot

**Enterprise-Grade Streaming IMS/VoLTE/VoWiFi PCAP Troubleshooting & Root Cause Analysis Platform**

IMS Copilot is an intelligent telecom troubleshooting platform designed for IMS, VoLTE, VoWiFi, Core Network, CSCF, TAS, SBC, NOC, and 3GPP Validation engineers. It transforms multi-gigabyte PCAP/PCAPNG captures (100 MB to 100 GB+) into correlated SIP + Diameter call flows, automated 3GPP compliance diagnostics, pinpointed failure nodes, and human-readable AI Root Cause Analysis—reducing Mean Time to Resolution (MTTR) from hours to minutes.

---

## Key Capabilities

- **Streaming PCAP/PCAPNG Ingestion (up to 100 GB+)**: Chunked multipart upload + constant-memory TShark `-T fields` pipeline (never `-T json` or `-T pdml`, never loads traces into RAM).
- **SIP Session Builder**: Extracts Call-ID, Caller/Callee (IMPU/MSISDN), Methods, Response Codes, Source/Dest IPs, CSeq, SDP media/preconditions, P-Asserted-Identity, Reason (Q.850), and IMS procedure classification (Registration, MO/MT Voice, Emergency, Conference, Transfer, Hold/Resume, VoLTE, VoWiFi, SRVCC, SMS over IMS, OPTIONS, Presence, MSRP).
- **Diameter Correlation Engine**: Parses Cx/Dx (`UAR/UAA`, `SAR/SAA`, `MAR/MAA`, `LIR/LIA`) and Rx/Gx (`AAR/AAA`, `RAR/RAA`, `STR/STA`, `ASR/ASA`, `CCR/CCA`) and correlates them to SIP dialogs via `Session-Id`, `Public-Identity`, `User-Name` (IMPI), `Framed-IP-Address`, node mapping, and time-window matching.
- **Call State & Failure Point Detection**: Classifies calls (`SUCCESS`, `FAILED`, `INCOMPLETE`, `CANCELLED`, `BUSY`, `USER_NOT_FOUND`, `TIMEOUT`, `DECLINED`) and isolates the **first network element generating the failure** (`UE`, `P-CSCF`, `I-CSCF`, `S-CSCF`, `E-CSCF`, `BGCF`, `MGCF`, `TAS`, `SBC`, `MRF`, `PCRF`, `PCF`, `HSS`, `UDM`, `UDR`, `SMF`, `AMF`, `IMS_AS`).
- **Automated Ladder Diagrams**: Interactive SIP + Diameter ladder view and ASCII/Mermaid export.
- **3GPP Compliance Engine**: Validates flows against **TS 24.229**, **TS 23.228**, **TS 29.228**, and **TS 29.229** (missing PRACK/100rel, registration 401/200 violations, unexpected SIP state transitions, Rx/Cx policy & auth violations).
- **Root Cause Analysis (RCA) & AI Copilot**: Evidence-grounded diagnostics citing exact packet numbers, offending network nodes, likely causes, and operational checks.

---

## Repository Structure

```text
ims-copilot/ (workspace root)
├── backend/                    # Python 3.12+ FastAPI, Celery worker, TShark streaming parsers & engines
│   ├── app/
│   │   ├── api/v1/             # REST & WebSocket/SSE API routers
│   │   ├── core/               # Settings, logging, exceptions, security
│   │   ├── db/                 # SQLAlchemy 2.0 async models, session, repositories
│   │   ├── engines/            # Correlation, State, Failure Point, Ladder, 3GPP Compliance, RCA, AI Copilot
│   │   ├── parsers/            # Streaming TShark -T fields runner, SIP, Diameter, Multi-protocol parsers
│   │   ├── schemas/            # Pydantic v2 API & domain schemas
│   │   ├── search/             # Elasticsearch client, index templates & query builders
│   │   └── workers/            # Celery tasks & streaming pipeline orchestrator
│   ├── alembic/                # Database migrations
│   └── tests/                  # Unit & integration tests (pytest)
├── db/                         # Standalone PostgreSQL DDL & seed data
├── frontend/                   # Next.js 14+ (App Router), React, TypeScript, Tailwind CSS
│   └── src/
│       ├── app/                # Pages (Dashboard, Captures, Calls, Call Detail + Copilot, Topology)
│       ├── components/         # LadderDiagram, CopilotChat, UploadDropzone, ComplianceTable, etc.
│       ├── lib/                # Typed API client & formatters
│       └── types/              # Shared TypeScript interfaces
├── deploy/
│   ├── docker/                 # Production multi-stage Dockerfiles & Nginx/TShark setup
│   ├── k8s/                    # Kubernetes manifests (Namespace, StatefulSets, Deployments, HPA, Ingress)
│   └── openshift/              # OpenShift Routes, DeploymentConfigs, restricted-v2 SCC compatible manifests
├── docs/                       # Architecture, API Reference, and Deployment Guide
└── docker-compose.yml          # Local/Enterprise full-stack orchestration
```

---

## Quick Start (Docker Compose)

```bash
docker compose up -d --build
```

- **Frontend UI**: http://localhost:3000
- **FastAPI Docs (Swagger/OpenAPI)**: http://localhost:8000/docs
- **Health Check**: http://localhost:8000/api/v1/health

See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md), [docs/API.md](docs/API.md), and [docs/DEPLOYMENT.md](docs/DEPLOYMENT.md) for full details.
