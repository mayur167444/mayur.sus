
import logging
import os
from typing import Annotated, Any, Literal

from fastapi import APIRouter, HTTPException, Query
from pydantic import ValidationError

from app.adapters.cowrie import normalize_cowrie_event
from app.adapters.snort import normalize_snort_event
from app.adapters.suricata import normalize_suricata_event
from app.schemas.events import EventCreate
from app.services.event_service import create_event, get_events
from app.services.normalization_service import normalize_event
from app.services.cowrie_ingestion_service import ingest_cowrie_log
from app.services.snort_ingestion_service import ingest_snort_log
from app.services.suricata_ingestion_service import ingest_suricata_log

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/events", tags=["Security Events"])


@router.post("", status_code=201)
async def ingest_event(event: EventCreate):
    try:
        normalized_event = normalize_event(**event.model_dump())
        return create_event(normalized_event)

    except (ValueError, ValidationError) as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid security event data",
        ) from error

    except Exception as error:
        logger.exception("Failed to store security event")
        raise HTTPException(
            status_code=500,
            detail="Failed to store security event",
        ) from error


@router.post("/suricata", status_code=201)
async def ingest_suricata_event(raw_event: dict[str, Any]):
    try:
        normalized_event = normalize_suricata_event(raw_event)

    except (ValueError, ValidationError) as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid Suricata event data",
        ) from error

    try:
        return create_event(normalized_event)

    except Exception as error:
        logger.exception("Failed to store Suricata event")
        raise HTTPException(
            status_code=500,
            detail="Failed to store Suricata event",
        ) from error


@router.post("/snort", status_code=201)
async def ingest_snort_event(raw_event: dict[str, Any]):
    try:
        normalized_event = normalize_snort_event(raw_event)

    except (ValueError, ValidationError) as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid Snort event data",
        ) from error

    try:
        return create_event(normalized_event)

    except Exception as error:
        logger.exception("Failed to store Snort event")
        raise HTTPException(
            status_code=500,
            detail="Failed to store Snort event",
        ) from error


@router.post("/cowrie", status_code=201)
async def ingest_cowrie_event(raw_event: dict[str, Any]):
    try:
        normalized_event = normalize_cowrie_event(raw_event)

    except (ValueError, ValidationError) as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid Cowrie event data",
        ) from error

    try:
        return create_event(normalized_event)

    except Exception as error:
        logger.exception("Failed to store Cowrie event")
        raise HTTPException(
            status_code=500,
            detail="Failed to store Cowrie event",
        ) from error


@router.post("/suricata/ingest")
def ingest_suricata_log_file():
    log_path = os.getenv("SURICATA_EVE_LOG_PATH")

    if not log_path:
        raise HTTPException(
            status_code=503,
            detail="Suricata EVE log path is not configured",
        )

    try:
        return ingest_suricata_log(log_path)

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="Configured Suricata EVE log file was not found",
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid Suricata EVE log data",
        ) from error

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to read Suricata EVE log file",
        ) from error


@router.post("/snort/ingest")
def ingest_snort_log_file():
    log_path = os.getenv("SNORT_ALERT_LOG_PATH")

    if not log_path:
        raise HTTPException(
            status_code=503,
            detail="Snort alert log path is not configured",
        )

    try:
        return ingest_snort_log(log_path)

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="Configured Snort alert log file was not found",
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid Snort alert log data",
        ) from error

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to read Snort alert log file",
        ) from error


@router.post("/cowrie/ingest")
def ingest_cowrie_log_file():
    log_path = os.getenv("COWRIE_LOG_PATH")

    if not log_path:
        raise HTTPException(
            status_code=503,
            detail="Cowrie log path is not configured",
        )

    try:
        return ingest_cowrie_log(log_path)

    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="Configured Cowrie log file was not found",
        ) from error

    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid Cowrie log data",
        ) from error

    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to read Cowrie log file",
        ) from error


@router.get("")
async def list_events(
    severity: Annotated[
        Literal["info", "low", "medium", "high", "critical"] | None,
        Query()
    ] = None,
    source: Literal[
        "suricata",
        "snort",
        "yara",
        "cowrie",
        "wazuh",
        "osquery",
        "clamav",
    ] | None = Query(default=None),
    limit: int = Query(default=100, ge=1, le=500),
):
    return get_events(
        severity=severity,
        source=source,
        limit=limit,
    )

from app.adapters.wazuh import normalize_wazuh_event
from app.services.wazuh_ingestion_service import ingest_wazuh_log


@router.post("/wazuh", status_code=201)
async def ingest_wazuh_event(raw_event: dict[str, Any]):
    try:
        normalized_event = normalize_wazuh_event(raw_event)
    except (ValueError, ValidationError) as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid Wazuh event data",
        ) from error

    try:
        return create_event(normalized_event)
    except Exception as error:
        logger.exception("Failed to store Wazuh event")
        raise HTTPException(
            status_code=500,
            detail="Failed to store Wazuh event",
        ) from error


@router.post("/wazuh/ingest")
def ingest_wazuh_log_file():
    log_path = os.getenv("WAZUH_ALERT_LOG_PATH")

    if not log_path:
        raise HTTPException(
            status_code=503,
            detail="Wazuh alert log path is not configured",
        )

    try:
        return ingest_wazuh_log(log_path)
    except FileNotFoundError as error:
        raise HTTPException(
            status_code=503,
            detail="Configured Wazuh alert log file was not found",
        ) from error
    except ValueError as error:
        raise HTTPException(
            status_code=422,
            detail="Invalid Wazuh alert log data",
        ) from error
    except OSError as error:
        raise HTTPException(
            status_code=500,
            detail="Unable to read Wazuh alert log file",
        ) from error
