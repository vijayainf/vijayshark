"""Chunked & streaming PCAP/PCAPNG upload and capture lifecycle endpoints."""

from __future__ import annotations

import math
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

import aiofiles
from fastapi import APIRouter, Depends, File, HTTPException, Request, UploadFile, status
from sqlalchemy import desc, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings, get_settings
from app.db.models import Capture, UploadSession
from app.db.session import get_db
from app.schemas.domain import (
    CaptureStatus,
    CaptureSummary,
    UploadChunkResponse,
    UploadCompleteRequest,
    UploadInitRequest,
    UploadInitResponse,
)
from app.workers.celery_app import process_capture_task

router = APIRouter(prefix="/captures", tags=["Captures & Streaming Upload"])

ALLOWED_EXTENSIONS = {"pcap", "pcapng"}


def _validate_extension(filename: str) -> str:
    ext = Path(filename).suffix.lower().lstrip(".")
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Unsupported capture format '{ext}'. Supported: .pcap, .pcapng",
        )
    return ext


@router.post("/uploads/init", response_model=UploadInitResponse, status_code=status.HTTP_201_CREATED)
async def init_chunked_upload(
    payload: UploadInitRequest,
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> UploadInitResponse:
    """Initialize a resumable chunked upload for large PCAP/PCAPNG files (100 MB - 100 GB+)."""
    ext = _validate_extension(payload.filename)
    if payload.total_size_bytes > settings.max_upload_size_bytes:
        raise HTTPException(
            status_code=status.HTTP_413_REQUEST_ENTITY_TOO_LARGE,
            detail="Capture exceeds configured maximum upload size.",
        )

    capture_id = uuid.uuid4()
    safe_name = Path(payload.filename).name
    target_path = settings.captures_dir / f"{capture_id}_{safe_name}"

    total_chunks = max(1, math.ceil(payload.total_size_bytes / payload.chunk_size_bytes))

    capture = Capture(
        id=capture_id,
        filename=safe_name,
        file_format=ext,
        file_size_bytes=payload.total_size_bytes,
        storage_path=str(target_path),
        status=CaptureStatus.UPLOADING,
        uploaded_by=payload.uploaded_by,
    )
    upload_session = UploadSession(
        capture_id=capture_id,
        total_size_bytes=payload.total_size_bytes,
        chunk_size_bytes=payload.chunk_size_bytes,
        total_chunks=total_chunks,
        received_chunks=[],
        bytes_received=0,
        expires_at=datetime.now(timezone.utc) + timedelta(hours=24),
    )
    db.add(capture)
    db.add(upload_session)
    await db.commit()

    # Pre-create sparse/empty file for random-offset chunk writes
    target_path.parent.mkdir(parents=True, exist_ok=True)
    target_path.touch(exist_ok=True)

    return UploadInitResponse(
        upload_id=upload_session.id,
        capture_id=capture_id,
        chunk_size_bytes=payload.chunk_size_bytes,
        total_chunks=total_chunks,
        status=CaptureStatus.UPLOADING,
    )


@router.put("/uploads/{upload_id}/chunks/{chunk_index}", response_model=UploadChunkResponse)
async def upload_chunk(
    upload_id: uuid.UUID,
    chunk_index: int,
    request: Request,
    db: AsyncSession = Depends(get_db),
) -> UploadChunkResponse:
    """Stream one binary chunk directly to its byte offset on disk without buffering whole capture."""
    session = await db.get(UploadSession, upload_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Upload session not found")
    if chunk_index < 0 or chunk_index >= session.total_chunks:
        raise HTTPException(status_code=400, detail="Invalid chunk_index")

    capture = await db.get(Capture, session.capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture record missing")

    offset = chunk_index * session.chunk_size_bytes
    written = 0

    # Stream request body directly to target file at offset
    async with aiofiles.open(capture.storage_path, "r+b") as fp:
        await fp.seek(offset)
        async for data_block in request.stream():
            if data_block:
                await fp.write(data_block)
                written += len(data_block)

    received = set(session.received_chunks or [])
    if chunk_index not in received:
        received.add(chunk_index)
        session.received_chunks = sorted(received)
        session.bytes_received = min(session.total_size_bytes, session.bytes_received + written)
        await db.commit()

    return UploadChunkResponse(
        upload_id=session.id,
        capture_id=session.capture_id,
        chunk_index=chunk_index,
        bytes_received=session.bytes_received,
        total_size_bytes=session.total_size_bytes,
        received_chunks_count=len(session.received_chunks),
        total_chunks=session.total_chunks,
    )


@router.post("/uploads/{upload_id}/complete", response_model=CaptureSummary)
async def complete_chunked_upload(
    upload_id: uuid.UUID,
    payload: UploadCompleteRequest | None = None,
    db: AsyncSession = Depends(get_db),
) -> CaptureSummary:
    """Finalize chunked upload and dispatch asynchronous TShark streaming pipeline."""
    session = await db.get(UploadSession, upload_id)
    if session is None:
        raise HTTPException(status_code=404, detail="Upload session not found")

    if len(session.received_chunks) < session.total_chunks:
        raise HTTPException(
            status_code=400,
            detail=f"Upload incomplete: received {len(session.received_chunks)}/{session.total_chunks} chunks",
        )

    await db.execute(
        update(Capture)
        .where(Capture.id == session.capture_id)
        .values(
            status=CaptureStatus.QUEUED,
            sha256=payload.sha256 if payload else None,
            progress_pct=1.0,
        )
    )
    await db.commit()

    process_capture_task.delay(str(session.capture_id))
    capture = await db.get(Capture, session.capture_id)
    assert capture is not None
    return CaptureSummary.model_validate(capture)


@router.post("/upload", response_model=CaptureSummary, status_code=status.HTTP_202_ACCEPTED)
async def direct_stream_upload(
    file: UploadFile = File(...),
    uploaded_by: str = "noc-engineer",
    db: AsyncSession = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> CaptureSummary:
    """Convenience single-request streaming upload (streams in 4 MB blocks to disk, never RAM)."""
    filename = file.filename or "capture.pcap"
    ext = _validate_extension(filename)

    capture_id = uuid.uuid4()
    safe_name = Path(filename).name
    target_path = settings.captures_dir / f"{capture_id}_{safe_name}"
    target_path.parent.mkdir(parents=True, exist_ok=True)

    total_bytes = 0
    async with aiofiles.open(target_path, "wb") as out_fp:
        while True:
            chunk = await file.read(4 * 1024 * 1024)
            if not chunk:
                break
            await out_fp.write(chunk)
            total_bytes += len(chunk)

    capture = Capture(
        id=capture_id,
        filename=safe_name,
        file_format=ext,
        file_size_bytes=total_bytes,
        storage_path=str(target_path),
        status=CaptureStatus.QUEUED,
        progress_pct=1.0,
        uploaded_by=uploaded_by,
    )
    db.add(capture)
    await db.commit()
    await db.refresh(capture)

    process_capture_task.delay(str(capture_id))
    return CaptureSummary.model_validate(capture)


@router.get("", response_model=list[CaptureSummary])
async def list_captures(
    limit: int = 50,
    offset: int = 0,
    db: AsyncSession = Depends(get_db),
) -> list[CaptureSummary]:
    rows = (
        await db.execute(
            select(Capture).order_by(desc(Capture.created_at)).offset(offset).limit(min(limit, 200))
        )
    ).scalars().all()
    return [CaptureSummary.model_validate(r) for r in rows]


@router.get("/{capture_id}", response_model=CaptureSummary)
async def get_capture(capture_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> CaptureSummary:
    capture = await db.get(Capture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    return CaptureSummary.model_validate(capture)


@router.delete("/{capture_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_capture(capture_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> None:
    capture = await db.get(Capture, capture_id)
    if capture is None:
        raise HTTPException(status_code=404, detail="Capture not found")
    storage_file = Path(capture.storage_path)
    await db.delete(capture)
    await db.commit()
    if storage_file.exists():
        storage_file.unlink(missing_ok=True)
