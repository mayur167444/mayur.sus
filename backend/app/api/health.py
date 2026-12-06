import asyncio
import logging

from fastapi import APIRouter
from fastapi.responses import JSONResponse

from app.db.database import get_connection

router = APIRouter()
logger = logging.getLogger(__name__)


def check_database_connection():
    with get_connection() as connection:
        connection.execute("SELECT 1")


@router.get("/health", tags=["System"])
async def health_check():
    try:
        await asyncio.to_thread(check_database_connection)

        return {
            "status": "healthy",
            "service": "mayur.sus backend",
            "version": "0.1.0",
            "database": "connected",
        }

    except Exception:
        logger.exception("Health check failed: database unavailable")

        return JSONResponse(
            status_code=503,
            content={
                "status": "unhealthy",
                "service": "mayur.sus backend",
                "version": "0.1.0",
                "database": "disconnected",
            },
        )
