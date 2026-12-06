from fastapi import APIRouter

from app.services.metrics_service import get_dashboard_metrics

router = APIRouter(prefix="/metrics", tags=["Dashboard Metrics"])


@router.get("")
async def dashboard_metrics():
    return get_dashboard_metrics()
