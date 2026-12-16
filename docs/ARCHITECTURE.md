# IMS Copilot — Enterprise Architecture

## 1. System Overview

IMS Copilot uses an **asynchronous, stream-first, constant-memory architecture** built to ingest 100 MB–100 GB+ PCAP/PCAPNG files and process millions of SIP, Diameter, RTP/RTCP, DNS, SCTP, HTTP/2, TLS, TCP, and UDP packets concurrently for 100+ engineers.

```text
+-------------------+      Chunked Resumable Upload      +--------------------------+
|  Next.js / React  | ---------------------------------> |  FastAPI Ingestion API   |
|  Tailwind UI      | <--------------------------------- |  (Async REST + SSE/WS)   |
+-------------------+   Search / Ladder / Copilot Q&A    +------------+-------------+
                                                                      |
                        +---------------------------------------------+--------------------------------+
                        |                                             |                                |
                        v                                             v                                v
             +----------+-----------+                     +-----------+----------+          +----------+-----------+
             |  Shared Object/PVC   |                     |  Redis Broker/State  |          |     PostgreSQL       |
             |  (/data/captures)    |                     |  (Job Queue + Cache) |          |  (Relational Store)  |
             +----------+-----------+                     +-----------+----------+          +----------+-----------+
                        |                                             |                                ^
                        |  Streamed File Read                         v                                |
                        +-------------------------------> +-----------+----------+                     |
                                                          |  Celery Stream Worker|---------------------+
                                                          |  (TShark -T fields)  |    Batch Upserts (COPY/Bulk)
                                                          +-----------+----------+
                                                                      |
                                                                      v
                                                          +-----------+----------+
                                                          |    Elasticsearch     |
                                                          |  (Call-ID, MSISDN,   |
                                                          |   IMPU, IMPI, Diam)  |
                                                          +----------------------+
```

---

## 2. Streaming Packet Processing Pipeline (Constant Memory)

Large captures (10 GB – 100 GB) **cannot** be loaded into RAM, and TShark `-T json` / `-T pdml` produces 10x–30x XML/JSON inflation that causes OOM kills.

IMS Copilot enforces:
1. **Chunked Resumable Upload (`/api/v1/captures/uploads/*`)**:
   - Uploads 16 MB–64 MB chunks sequentially or in parallel directly to disk/PVC (`aiofiles` streaming write), verifying SHA-256 checksums without buffering the payload in Python heap.
2. **TShark `-T fields` Subprocess Streaming**:
   - Invokes `tshark -r <file> -n -l -T fields -E header=n -E separator=\t -E occurrence=f -E quote=n ...` with curated display/protocol fields covering SIP, Diameter, RTP, RTCP, DNS, SCTP, HTTP/2, TLS, TCP, and UDP.
   - Reads `stdout` line-by-line via `subprocess.Popen` / `asyncio.create_subprocess_exec` with bounded batch buffers (e.g., 2,000 events per batch flush).
   - Memory footprint remains flat (~150–300 MB per worker) regardless of whether the PCAP is 100 MB or 100 GB.
3. **LRU/Bounded Dialog State + Out-of-Core Aggregation**:
   - During streaming pass 1, events are parsed into compact structs, written in bulk batches to `protocol_events` (partitioned by `capture_id`), and aggregated into active SIP/Diameter dialog accumulators with periodic checkpoint flushing to PostgreSQL.
   - Pass 2 (per-call correlation & analysis) executes over indexed call batches from PostgreSQL without re-reading the PCAP.

---

## 3. Core Analytical Engines

| Engine | Responsibility | Standards / Logic |
|---|---|---|
| **Network Element Resolver** | Maps IPs, ports, `Via`/`Origin-Host`/`User-Agent` to IMS Network Functions | P-CSCF, I-CSCF, S-CSCF, E-CSCF, BGCF, MGCF, TAS, SBC, MRF, PCRF, PCF, HSS, UDM, UDR, SMF, AMF, IMS_AS |
| **SIP Session Builder** | Groups messages by `Call-ID`, detects IMS procedure, extracts IMPU/IMPI/MSISDN, SDP media, Q.850 Reason | Registration, MO/MT Voice, Emergency, Conference, Transfer, Hold/Resume, VoLTE, VoWiFi, SRVCC, SMS, OPTIONS, Presence, MSRP |
| **Diameter Correlation Engine** | Links Cx/Dx (`UAR`, `SAR`, `MAR`, `LIR`) and Rx/Gx (`AAR`, `RAR`, `STR`, `ASR`, `CCR`) to SIP calls | `Session-Id`, `Public-Identity`, `User-Name`, `Framed-IP-Address`, node-IP + time-window scoring |
| **Call State & Failure Point** | Classifies final outcome & pinpoints **first** node originating an error | Distinguishes proxy-relayed 4xx/5xx/6xx from the first originating hop (`TAS` vs `S-CSCF` vs `P-CSCF`) |
| **Ladder Generator** | Builds ordered actor columns + message arrows + failure markers | Outputs JSON for interactive UI SVG + ASCII / Mermaid text diagrams |
| **3GPP Compliance Engine** | Rule-based protocol state machine & header validator | TS 24.229, TS 23.228, TS 29.228, TS 29.229 |
| **Root Cause Analysis Engine** | Maps SIP codes, Diameter Result/Experimental codes, Q.850 causes, SDP & transport drops to actionable causes | Confidence-scored causes, evidence frames, remediation runbooks |
| **AI Copilot Layer** | Natural-language Q&A grounded strictly in persisted call facts, packet frames, and 3GPP rules | Deterministic Telecom Synthesizer + optional LLM (OpenAI/Azure/vLLM/Ollama) |

---

## 4. Database & Search Design

- **PostgreSQL 16**:
  - `network_elements`: Known IP/subnet/FQDN/port mappings to IMS NF types & hostnames.
  - `captures`: Upload metadata, file size, SHA-256, processing status, packet/call counters.
  - `sip_calls`: One row per Call-ID per capture with caller, callee, procedure, state, failure node, timestamps, and summary.
  - `diameter_sessions`: Diameter `Session-Id`, command codes (`UAR`, `SAR`, `MAR`, `LIR`, `AAR`, etc.), result codes, `Origin-Host`, `Public-Identity`, `User-Name`, correlated `sip_call_id`.
  - `protocol_events`: Partition-ready time-ordered packet events (SIP, Diameter, RTP, RTCP, DNS, SCTP, HTTP2, TLS, TCP, UDP) with frame number, src/dst IP+port, resolved src/dst NF, summary, and compact JSONB headers.
  - `root_cause_analysis`: Pinpointed failure node, root cause title, likely causes array, evidence packet numbers, 3GPP compliance violations, and recommended checks.
- **Elasticsearch 8**:
  - Index `ims_copilot_sessions` with edge-ngram & exact `keyword` subfields for sub-50ms search across `call_id`, `caller_msisdn`, `callee_msisdn`, `impu`, `impi`, `diameter_session_id`, `failure_node`, and `call_state`.

---

## 5. Scalability & High Availability

- **100 Concurrent Users**: Stateless FastAPI replicas behind Nginx/OpenShift Router with async `asyncpg` connection pools + Redis read caching.
- **100 GB PCAP Files**: Horizontal Celery worker pods (`KEDA` / `HPA` scaling on Redis queue depth) mounted on ReadWriteMany (RWX) CephFS/NFS/EFS storage, each running bounded-memory `tshark -T fields` streams.
- **Millions of SIP Messages**: Batch `COPY`/multi-row inserts (`2,000–5,000` rows/flush), BRIN/B-tree composite indexes on `(capture_id, frame_number)` and `(sip_call_id, timestamp)`, and Elasticsearch bulk `_bulk` indexing.
