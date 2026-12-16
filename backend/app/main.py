"""FastAPI Application Entrypoint for IMS Copilot."""

from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import ORJSONResponse

from app.api.v1.router import api_router
from app.core.config import get_settings
from app.core.logging import configure_logging
from app.search.es_client import TelecomSearchClient

settings = get_settings()
configure_logging()


@asynccontextmanager
async def lifespan(_app: FastAPI):
    # Ensure Elasticsearch index exists on startup (non-fatal if ES still booting)
    TelecomSearchClient(settings).ensure_index_sync()
    yield


app = FastAPI(
    title="IMS Copilot API",
    description=(
        "Enterprise-grade streaming PCAP/PCAPNG troubleshooting platform for IMS, VoLTE, "
        "VoWiFi, SIP/Diameter correlation, 3GPP compliance validation, and AI Root Cause Analysis."
    ),
    version=settings.app_version,
    default_response_class=ORJSONResponse,
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(api_router, prefix=settings.api_v1_prefix)
