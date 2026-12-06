from typing import Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import BaseModel

from app.services.incident_service import (
    correlate_events,
    get_incident,
    get_incidents,
    update_incident_status,
)

router = APIRouter(prefix="/incidents", tags=["Incident Management"])


class IncidentStatusUpdate(BaseModel):
    status: Literal["open", "investigating", "resolved"]


@router.post("/correlate")
def run_correlation(
    window_minutes: int = Query(default=15, ge=1, le=1440),
):
    try:
        return correlate_events(window_minutes)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error


@router.get("")
def list_incidents(
    status: Literal["open", "investigating", "resolved"] | None = None,
    limit: int = Query(default=100, ge=1, le=500),
):
    return get_incidents(status=status, limit=limit)


@router.get("/{incident_id}")
def incident_details(incident_id: int):
    incident = get_incident(incident_id)

    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    return incident


@router.patch("/{incident_id}")
def change_incident_status(
    incident_id: int,
    request: IncidentStatusUpdate,
):
    incident = update_incident_status(incident_id, request.status)

    if incident is None:
        raise HTTPException(status_code=404, detail="Incident not found")

    return incident
