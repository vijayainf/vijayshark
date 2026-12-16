"""Elasticsearch client & indexing/search for Call-ID, MSISDN, IMPU, IMPI, Diameter Session-ID."""

from __future__ import annotations

from typing import Any

import httpx
import structlog

from app.core.config import Settings

logger = structlog.get_logger(__name__)

INDEX_MAPPING: dict[str, Any] = {
    "settings": {
        "number_of_shards": 2,
        "number_of_replicas": 0,
        "analysis": {
            "analyzer": {
                "telecom_id_analyzer": {
                    "type": "custom",
                    "tokenizer": "standard",
                    "filter": ["lowercase"],
                }
            }
        },
    },
    "mappings": {
        "properties": {
            "sip_call_db_id": {"type": "keyword"},
            "capture_id": {"type": "keyword"},
            "call_id": {"type": "text", "analyzer": "telecom_id_analyzer", "fields": {"raw": {"type": "keyword"}}},
            "caller_msisdn": {"type": "text", "fields": {"raw": {"type": "keyword"}}},
            "callee_msisdn": {"type": "text", "fields": {"raw": {"type": "keyword"}}},
            "impu": {"type": "text", "analyzer": "telecom_id_analyzer", "fields": {"raw": {"type": "keyword"}}},
            "impi": {"type": "text", "analyzer": "telecom_id_analyzer", "fields": {"raw": {"type": "keyword"}}},
            "diameter_session_ids": {"type": "text", "analyzer": "telecom_id_analyzer", "fields": {"raw": {"type": "keyword"}}},
            "procedure_type": {"type": "keyword"},
            "call_state": {"type": "keyword"},
            "failure_node": {"type": "keyword"},
            "final_response_code": {"type": "integer"},
            "start_time": {"type": "date"},
        }
    },
}


class TelecomSearchClient:
    """Lightweight HTTP Elasticsearch client supporting sync bulk (workers) & async search (API)."""

    def __init__(self, settings: Settings) -> None:
        self.base_url = settings.elasticsearch_url.rstrip("/")
        self.index = settings.elasticsearch_index
        self.enabled = settings.elasticsearch_enabled

    def ensure_index_sync(self) -> None:
        if not self.enabled:
            return
        try:
            with httpx.Client(timeout=5.0) as client:
                r = client.head(f"{self.base_url}/{self.index}")
                if r.status_code == 404:
                    client.put(f"{self.base_url}/{self.index}", json=INDEX_MAPPING)
                    logger.info("es_index_created", index=self.index)
        except Exception as exc:
            logger.warning("es_ensure_index_failed", error=str(exc))

    def bulk_index_sessions_sync(self, docs: list[dict[str, Any]]) -> None:
        if not self.enabled or not docs:
            return
        self.ensure_index_sync()
        import json

        ndjson_lines: list[str] = []
        for doc in docs:
            ndjson_lines.append(json.dumps({"index": {"_index": self.index, "_id": doc["sip_call_db_id"]}}))
            ndjson_lines.append(json.dumps(doc))
        payload = "\n".join(ndjson_lines) + "\n"
        try:
            with httpx.Client(timeout=15.0) as client:
                resp = client.post(
                    f"{self.base_url}/_bulk",
                    content=payload,
                    headers={"Content-Type": "application/x-ndjson"},
                )
                resp.raise_for_status()
        except Exception as exc:
            logger.warning("es_bulk_index_failed", error=str(exc), doc_count=len(docs))

    async def search_call_ids(
        self,
        query: str,
        capture_id: str | None = None,
        call_state: str | None = None,
        failure_node: str | None = None,
        limit: int = 50,
    ) -> list[str] | None:
        """Search ES for matching sip_call_db_id list. Returns None if ES unavailable."""
        if not self.enabled:
            return None

        must: list[dict[str, Any]] = []
        if query:
            must.append(
                {
                    "multi_match": {
                        "query": query,
                        "fields": [
                            "call_id^3",
                            "call_id.raw^4",
                            "caller_msisdn^3",
                            "callee_msisdn^3",
                            "impu^2",
                            "impi^2",
                            "diameter_session_ids^2",
                        ],
                        "type": "best_fields",
                        "fuzziness": "AUTO",
                    }
                }
            )
        filters: list[dict[str, Any]] = []
        if capture_id:
            filters.append({"term": {"capture_id": capture_id}})
        if call_state:
            filters.append({"term": {"call_state": call_state}})
        if failure_node:
            filters.append({"term": {"failure_node": failure_node}})

        body = {
            "size": limit,
            "_source": ["sip_call_db_id"],
            "query": {"bool": {"must": must or [{"match_all": {}}], "filter": filters}},
            "sort": [{"_score": "desc"}, {"start_time": {"order": "desc", "unmapped_type": "date"}}],
        }
        try:
            async with httpx.AsyncClient(timeout=4.0) as client:
                resp = await client.post(f"{self.base_url}/{self.index}/_search", json=body)
                if resp.status_code == 404:
                    return None
                resp.raise_for_status()
                hits = resp.json().get("hits", {}).get("hits", [])
                return [h["_source"]["sip_call_db_id"] for h in hits if "_source" in h]
        except Exception as exc:
            logger.warning("es_search_fallback_to_pg", error=str(exc))
            return None
