# IMS Copilot — REST API Documentation

Base URL: `/api/v1` (Interactive OpenAPI Swagger UI available at `/docs`)

---

## 1. Health Check
- `GET /api/v1/health`
  - Verifies PostgreSQL connectivity and `tshark` binary availability.

---

## 2. Streaming PCAP/PCAPNG Upload & Captures

### 2.1 Initialize Resumable Chunked Upload (Recommended for 100 MB – 100 GB+)
`POST /api/v1/captures/uploads/init`
```json
{
  "filename": "core_ims_capture_50gb.pcapng",
  "total_size_bytes": 53687091200,
  "chunk_size_bytes": 33554432,
  "uploaded_by": "noc-engineer"
}
```
Response (`201 Created`):
```json
{
  "upload_id": "3c6d92f2-...",
  "capture_id": "a91f0b12-...",
  "chunk_size_bytes": 33554432,
  "total_chunks": 1600,
  "status": "UPLOADING"
}
```

### 2.2 Stream Binary Chunk
`PUT /api/v1/captures/uploads/{upload_id}/chunks/{chunk_index}`
- Content-Type: `application/octet-stream`
- Streams request body directly to byte offset `chunk_index * chunk_size_bytes` on disk without buffering in memory.

### 2.3 Complete Upload & Trigger TShark Pipeline
`POST /api/v1/captures/uploads/{upload_id}/complete`
- Queues Celery `ims_copilot.process_capture` streaming job.

### 2.4 Direct Single-Request Streaming Upload (Small/Medium Traces)
`POST /api/v1/captures/upload` (`multipart/form-data` with `file`)

### 2.5 List / Inspect / Delete Captures
- `GET /api/v1/captures?limit=50&offset=0`
- `GET /api/v1/captures/{capture_id}`
- `DELETE /api/v1/captures/{capture_id}`

---

## 3. Call Search, Ladder Diagrams, RCA & AI Copilot

### 3.1 Full-Text & Filtered Call Search
`GET /api/v1/calls?q=call-123&call_state=FAILED&failure_node=TAS&limit=50`
- Queries Elasticsearch across `call_id`, `caller_msisdn`, `callee_msisdn`, `impu`, `impi`, and `diameter_session_ids` (with automatic PostgreSQL fallback).

### 3.2 Full Call Troubleshooting Bundle
`GET /api/v1/calls/{call_db_id}`
- Returns SIP call metadata, ordered `events`, correlated `diameter_sessions`, interactive + ASCII + Mermaid `ladder`, and `root_cause` (with 3GPP compliance violations & recommended checks).

### 3.3 AI Copilot Q&A
`POST /api/v1/calls/{call_db_id}/copilot`
```json
{
  "question": "Why did this call fail?",
  "history": []
}
```
Response:
```json
{
  "answer": "Call failed at TAS01.\nReason: 503 Service Unavailable.\nEvidence: Packet 4532.\n...",
  "failure_node": "TAS01",
  "reason": "503 Service Unavailable",
  "evidence_packets": [4532],
  "recommended_checks": [
    "Verify target node pod/VM health and SIP OPTIONS health checks.",
    "Check SIP route tables / iFC trigger points on S-CSCF."
  ],
  "compliance_references": [],
  "provider": "deterministic-telecom-engine"
}
```

---

## 4. IMS Network Elements & NOC Analytics

- `GET /api/v1/topology/elements` — List configured & auto-discovered IMS NFs.
- `POST /api/v1/topology/elements` — Register P-CSCF, I-CSCF, S-CSCF, TAS, SBC, HSS, PCRF, PCF, UDM, UDR, SMF, AMF, etc.
- `DELETE /api/v1/topology/elements/{element_id}` — Remove NF entry.
- `GET /api/v1/analytics/overview` — Aggregate NOC KPIs (`total_captures`, `total_sip_calls`, `success_rate_pct`, `failures_by_node`, `calls_by_state`).
