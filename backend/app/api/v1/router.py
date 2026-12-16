"""API v1 Router aggregator."""

from fastapi import APIRouter

from app.api.v1 import calls, captures, health, topology

api_router = APIRouter()
api_router.include_router(health.router)
api_router.include_router(captures.router)
api_router.include_router(calls.router)
api_router.include_router(topology.router)
