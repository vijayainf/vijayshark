"""Celery application and background streaming PCAP processing tasks."""

from __future__ import annotations

import uuid

from celery import Celery

from app.core.config import get_settings
from app.core.logging import configure_logging
from app.db.session import SyncSessionLocal
from app.workers.pipeline import process_capture_streaming

settings = get_settings()
configure_logging()

celery_app = Celery(
    "ims_copilot",
    broker=settings.celery_broker_url,
    backend=settings.celery_result_backend,
)

celery_app.conf.update(
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_acks_late=True,
    worker_prefetch_multiplier=1,  # Fair scheduling for 100GB PCAP jobs
    task_track_started=True,
    broker_connection_retry_on_startup=True,
)


@celery_app.task(name="ims_copilot.process_capture", bind=True, max_retries=1)
def process_capture_task(self, capture_id: str) -> dict[str, str]:
    """Celery background task executing constant-memory streaming analysis."""
    cid = uuid.UUID(capture_id)
    with SyncSessionLocal() as db:
        process_capture_streaming(cid, db=db, settings=settings)
    return {"capture_id": capture_id, "status": "COMPLETED"}
