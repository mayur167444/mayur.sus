from fastapi import APIRouter, HTTPException

from app.services.osquery_ingestion_service import ingest_osquery_results
from app.services.event_service import get_events, count_events

router = APIRouter(prefix="/osquery", tags=["osquery"])


@router.post("/collect/{query_name}")
def collect_osquery_data(query_name: str):
    try:
        return ingest_osquery_results(query_name)
    except ValueError as error:
        raise HTTPException(status_code=422, detail=str(error)) from error
    except RuntimeError as error:
        raise HTTPException(status_code=503, detail=str(error)) from error
    except OSError as error:
        raise HTTPException(
            status_code=500, detail="Unable to execute osquery"
        ) from error


@router.get("/inventory")
def get_osquery_inventory(
    query: str | None = None,
    limit: int = 50,
    offset: int = 0,
):
    limit = max(1, min(limit, 200))
    offset = max(0, offset)

    total_records = count_events(source="osquery", query_name=query)
    events = get_events(
        source="osquery",
        limit=limit,
        offset=offset,
        query_name=query,
    )

    items = [
        {
            "id": event["id"],
            "hostname": event["hostname"],
            "timestamp": event["timestamp"],
            "query": event["raw_event"].get("name"),
            "result": event["raw_event"].get("result", {}),
        }
        for event in events
    ]

    return {
        "total_records": total_records,
        "limit": limit,
        "offset": offset,
        "items": items,
    }
