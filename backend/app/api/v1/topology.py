"""Network Elements Topology Registry & NOC Analytics KPI Endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.db.models import Capture, DiameterSession, NetworkElement, SipCall
from app.db.session import get_db
from app.schemas.domain import CallState, NetworkElementCreate, NetworkElementOut

router = APIRouter(tags=["Topology & Analytics"])


@router.get("/topology/elements", response_model=list[NetworkElementOut])
async def list_network_elements(db: AsyncSession = Depends(get_db)) -> list[NetworkElementOut]:
    rows = (await db.execute(select(NetworkElement).order_by(NetworkElement.nf_type, NetworkElement.name))).scalars().all()
    return [NetworkElementOut.model_validate(r) for r in rows]


@router.post("/topology/elements", response_model=NetworkElementOut, status_code=status.HTTP_201_CREATED)
async def create_network_element(
    payload: NetworkElementCreate,
    db: AsyncSession = Depends(get_db),
) -> NetworkElementOut:
    ne = NetworkElement(**payload.model_dump(), is_auto_discovered=False)
    db.add(ne)
    await db.commit()
    await db.refresh(ne)
    return NetworkElementOut.model_validate(ne)


@router.delete("/topology/elements/{element_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_network_element(element_id: uuid.UUID, db: AsyncSession = Depends(get_db)) -> None:
    ne = await db.get(NetworkElement, element_id)
    if ne is None:
        raise HTTPException(status_code=404, detail="Network element not found")
    await db.delete(ne)
    await db.commit()


@router.get("/analytics/overview")
async def get_noc_overview(db: AsyncSession = Depends(get_db)) -> dict:
    """Aggregate KPIs for the IMS Copilot NOC Dashboard."""
    total_captures = (await db.execute(select(func.count(Capture.id)))).scalar_one()
    total_calls = (await db.execute(select(func.count(SipCall.id)))).scalar_one()
    total_diam = (await db.execute(select(func.count(DiameterSession.id)))).scalar_one()
    success_calls = (
        await db.execute(select(func.count(SipCall.id)).where(SipCall.call_state == CallState.SUCCESS))
    ).scalar_one()

    state_rows = (
        await db.execute(select(SipCall.call_state, func.count(SipCall.id)).group_by(SipCall.call_state))
    ).all()
    node_rows = (
        await db.execute(
            select(SipCall.failure_node, func.count(SipCall.id))
            .where(SipCall.failure_node.is_not(None))
            .group_by(SipCall.failure_node)
        )
    ).all()

    return {
        "total_captures": total_captures,
        "total_sip_calls": total_calls,
        "total_diameter_sessions": total_diam,
        "success_calls": success_calls,
        "failed_calls": max(0, total_calls - success_calls),
        "success_rate_pct": round((success_calls / total_calls) * 100.0, 2) if total_calls else 100.0,
        "calls_by_state": {str(st.value): cnt for st, cnt in state_rows},
        "failures_by_node": {str(nf.value): cnt for nf, cnt in node_rows if nf},
    }
