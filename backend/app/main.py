
import asyncio
import logging
import os
from contextlib import asynccontextmanager

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.types import ASGIApp, Scope, Receive, Send
from starlette.middleware.cors import CORSMiddleware
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.health import router as health_router
from app.api.events import router as events_router
from app.api.metrics import router as metrics_router
from app.db.database import initialize_database
from app.api.yara import router as yara_router
from app.api.incidents import router as incidents_router
from app.services.cowrie_ingestion_service import ingest_cowrie_log
from app.api.clamav import router as clamav_router
from app.api.osquery import router as osquery_router
from app.api.integrations import router as integrations_router


MAX_REQUEST_SIZE = 1 * 1024 * 1024  # 1 MB
COWRIE_POLL_INTERVAL = 10

logger = logging.getLogger(__name__)


class RequestSecurityMiddleware:
    def __init__(self, app: ASGIApp, max_request_size: int):
        self.app = app
        self.max_request_size = max_request_size

    async def __call__(
        self, scope: Scope, receive: Receive, send: Send
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        headers = scope.get("headers", [])

        content_lengths = [
            value for name, value in headers
            if name.lower() == b"content-length"
        ]
        transfer_encodings = [
            value for name, value in headers
            if name.lower() == b"transfer-encoding"
        ]

        if content_lengths and transfer_encodings:
            await self._reject(
                send, 400,
                "Content-Length and Transfer-Encoding cannot be combined",
            )
            return

        if len(content_lengths) > 1:
            await self._reject(send, 400, "Duplicate Content-Length headers")
            return

        content_length = content_lengths[0] if content_lengths else None

        if content_length is not None:
            try:
                if not content_length or not content_length.isdigit():
                    raise ValueError
                declared_size = int(content_length)
            except ValueError:
                await self._reject(send, 400, "Invalid Content-Length header")
                return

            if declared_size > self.max_request_size:
                await self._reject(send, 413, "Request body exceeds 1 MB limit")
                return

        messages = []
        total_size = 0

        while True:
            message = await receive()

            if message["type"] == "http.disconnect":
                return

            if message["type"] != "http.request":
                continue

            total_size += len(message.get("body", b""))

            if total_size > self.max_request_size:
                await self._reject(send, 413, "Request body exceeds 1 MB limit")
                return

            messages.append(message)

            if not message.get("more_body", False):
                break

        if content_length is not None and total_size != declared_size:
            await self._reject(send, 400, "Content-Length does not match request body")
            return

        message_index = 0

        async def replay_receive():
            nonlocal message_index

            if message_index < len(messages):
                message = messages[message_index]
                message_index += 1
                return message

            return await receive()

        async def secure_send(message):
            if message["type"] == "http.response.start":
                message["headers"] = list(message.get("headers", []))
                message["headers"].extend([
                    (b"x-content-type-options", b"nosniff"),
                    (b"x-frame-options", b"DENY"),
                    (b"referrer-policy", b"no-referrer"),
                    (b"cache-control", b"no-store"),
                ])
            await send(message)

        await self.app(scope, replay_receive, secure_send)

    async def _reject(self, send: Send, status_code: int, detail: str):
        body = JSONResponse(
            status_code=status_code,
            content={"detail": detail},
        ).body

        await send({
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode()),
                (b"x-content-type-options", b"nosniff"),
                (b"x-frame-options", b"DENY"),
                (b"referrer-policy", b"no-referrer"),
                (b"cache-control", b"no-store"),
            ],
        })
        await send({
            "type": "http.response.body",
            "body": body,
        })



async def cowrie_ingestion_worker():
    log_path = os.getenv("COWRIE_LOG_PATH")

    if not log_path:
        logger.warning("Cowrie ingestion disabled: COWRIE_LOG_PATH is not configured")
        return

    logger.info("Cowrie automatic ingestion started")

    while True:
        try:
            result = await asyncio.to_thread(ingest_cowrie_log, log_path)

            if result["processed"] > 0:
                logger.info("Cowrie ingestion result: %s", result)

        except Exception:
            logger.exception("Cowrie automatic ingestion failed")

        await asyncio.sleep(COWRIE_POLL_INTERVAL)


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()

    cowrie_task = asyncio.create_task(cowrie_ingestion_worker())

    try:
        yield
    finally:
        cowrie_task.cancel()

        try:
            await cowrie_task
        except asyncio.CancelledError:
            logger.info("Cowrie automatic ingestion stopped")


app = FastAPI(
    title="mayur.sus SOC API",
    description="Backend API for the mayur.sus Security Operations Center.",
    version="0.1.0",
    lifespan=lifespan,
)


app.add_middleware(
    TrustedHostMiddleware,
    allowed_hosts=["127.0.0.1", "localhost", "testserver"],
)


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5173",
        "http://localhost:5173",
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type", "Accept"],
)

app.add_middleware(
    RequestSecurityMiddleware,
    max_request_size=MAX_REQUEST_SIZE,
)


@app.get("/", tags=["System"])
async def root():
    return {
        "message": "Welcome to mayur.sus SOC API",
        "docs": "/docs",
        "health": "/api/v1/health",
    }


app.include_router(health_router, prefix="/api/v1")
app.include_router(events_router, prefix="/api/v1")
app.include_router(metrics_router, prefix="/api/v1")
app.include_router(yara_router, prefix="/api/v1")
app.include_router(clamav_router, prefix="/api/v1")
app.include_router(osquery_router, prefix="/api/v1")
app.include_router(integrations_router, prefix="/api/v1")
app.include_router(incidents_router, prefix="/api/v1")
