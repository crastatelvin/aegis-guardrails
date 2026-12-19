"""FastAPI application factory for the AEGIS Gateway."""

from __future__ import annotations

import hashlib
import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession

from .. import __version__
from ..config import get_settings
from ..db import get_session, reset_engine
from ..rate_limit import get_rate_limiter, reset_rate_limiter
from .events import hub
from .routes import (
    approvals,
    archive,
    audit,
    chat,
    detectors,
    keys,
    mcp,
    operations,
    policies,
    providers,
    rails,
    scim,
    sso,
    system,
    ws,
)
from .routes import auth as auth_routes
from .routes import settings as settings_routes
from .seed import init_app_data

logger = logging.getLogger("aegis.gateway")


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format='{"ts":"%(asctime)s","level":"%(levelname)s","logger":"%(name)s","message":"%(message)s"}',
    )


@asynccontextmanager
async def lifespan(app: FastAPI):
    settings = get_settings()
    configure_logging(settings.log_level)
    await init_app_data()
    logger.info("AEGIS Gateway %s started (env=%s)", settings.version, settings.env)
    yield
    await hub.close_all()
    reset_rate_limiter()
    await reset_engine()


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="AEGIS Guardrails",
        description="Production AI prompt and response security gateway",
        version=settings.version,
        docs_url="/docs" if settings.enable_docs else None,
        redoc_url="/redoc" if settings.enable_docs else None,
        openapi_url="/openapi.json" if settings.enable_docs else None,
        lifespan=lifespan,
    )
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["*"],
        allow_headers=["*"],
        expose_headers=[
            "X-Aegis-Request-Id",
            "X-Aegis-Trace-Id",
            "X-Aegis-Decision",
            "X-Aegis-Risk",
            "X-Aegis-Policy-Version",
            "X-Aegis-Stream-Mode",
            "X-Aegis-Provider",
            "X-RateLimit-Limit",
            "X-RateLimit-Remaining",
            "Retry-After",
        ],
    )

    @app.middleware("http")
    async def request_context_and_rate_limit(request: Request, call_next):
        request_id = request.headers.get("x-request-id") or f"req_{uuid.uuid4().hex[:20]}"
        request.state.request_id = request_id
        path = request.url.path
        skip_limits = path in {"/healthz", "/readyz", "/metrics"} or not path.startswith("/v1/")
        response = None
        if not skip_limits:
            auth_header = request.headers.get("authorization") or ""
            raw = auth_header[7:].strip() if auth_header.lower().startswith("bearer ") else (request.headers.get("x-api-key") or "")
            if raw:
                key_id = "tok_" + hashlib.sha256(raw.encode()).hexdigest()[:24]
            else:
                client = request.client.host if request.client else "unknown"
                key_id = f"ip_{client}"
            limit = settings.rate_limit_per_minute
            result = await get_rate_limiter().check(key_id, limit)
            if not result.allowed:
                return JSONResponse(
                    status_code=429,
                    content={
                        "error": {
                            "code": "AEG-4290",
                            "message": "Rate limit exceeded",
                            "retry_after_seconds": result.retry_after,
                            "request_id": request_id,
                        }
                    },
                    headers={**result.headers(), "X-Aegis-Request-Id": request_id},
                )
            response = await call_next(request)
            for header, value in result.headers().items():
                response.headers.setdefault(header, value)
        else:
            response = await call_next(request)
        response.headers.setdefault("X-Aegis-Request-Id", request_id)
        return response

    @app.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException):
        detail = exc.detail
        if isinstance(detail, dict):
            error = {
                "code": detail.get("code", "AEG-4000"),
                "message": detail.get("message", str(detail)),
                "request_id": getattr(request.state, "request_id", None),
            }
            for key in ("lint", "allowed", "approval_id", "approval_required"):
                if key in detail:
                    error[key] = detail[key]
        else:
            error = {"code": "AEG-4000", "message": str(detail), "request_id": getattr(request.state, "request_id", None)}
        return JSONResponse(status_code=exc.status_code, content={"error": error}, headers=exc.headers or {})

    from .routes.scim import ScimError, scim_error_response

    @app.exception_handler(ScimError)
    async def scim_error_handler(request: Request, exc: ScimError):
        return scim_error_response(exc)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError):
        issues = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err.get("loc", []))
            issues.append(f"{loc}: {err.get('msg', 'invalid')}")
        return JSONResponse(
            status_code=422,
            content={
                "error": {
                    "code": "AEG-4220",
                    "message": "; ".join(issues)[:500],
                    "request_id": getattr(request.state, "request_id", None),
                }
            },
        )

    @app.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception):
        logger.exception("Unhandled error on %s %s: %s", request.method, request.url.path, exc)
        return JSONResponse(
            status_code=500,
            content={
                "error": {
                    "code": "AEG-5000",
                    "message": "Internal server error",
                    "request_id": getattr(request.state, "request_id", None),
                }
            },
        )

    app.include_router(system.router)
    app.include_router(auth_routes.router)
    app.include_router(rails.router)
    app.include_router(chat.router)
    app.include_router(policies.router)
    app.include_router(detectors.router)
    app.include_router(providers.router)
    app.include_router(keys.router)
    app.include_router(audit.router)
    app.include_router(settings_routes.router)
    app.include_router(ws.router)
    app.include_router(operations.router)
    app.include_router(approvals.router)
    app.include_router(sso.router)
    app.include_router(scim.router)
    app.include_router(mcp.router)
    app.include_router(archive.router)

    @app.get("/", include_in_schema=False)
    async def root() -> dict:
        return {
            "service": "AEGIS Guardrails",
            "status": "online",
            "version": __version__,
            "docs": "/docs" if settings.enable_docs else None,
        }

    @app.middleware("http")
    async def timing_header(request: Request, call_next):
        started = time.perf_counter()
        response = await call_next(request)
        response.headers["X-Aegis-Response-Time-Ms"] = f"{(time.perf_counter() - started) * 1000:.2f}"
        return response

    return app


app = create_app()


def get_db():
    return Depends(get_session)


__all__ = ["app", "create_app", "get_db", "AsyncSession"]
