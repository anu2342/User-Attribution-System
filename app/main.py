
import asyncio
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException
from fastapi.openapi.utils import get_openapi

from app.api.routes import router
from app.database.jobs import initialize_database, database_ready
from app.workers.worker import periodic_job_recovery


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()

    recovery_task = asyncio.create_task(
        periodic_job_recovery()
    )

    app.state.recovery_task = recovery_task

    try:
        yield

    finally:
        if not recovery_task.done():
            recovery_task.cancel()

        await asyncio.gather(
            recovery_task,
            return_exceptions=True,
        )

app = FastAPI(
    title="User Attribution Service",
    description="Evidence-based file operation user attribution API",
    version="1.0.0",
    lifespan=lifespan,
)

app.include_router(router)


def custom_openapi():
    if app.openapi_schema:
        return app.openapi_schema

    schema = get_openapi(
        title=app.title,
        version=app.version,
        description=app.description,
        routes=app.routes,
    )

    schema.setdefault("components", {}).setdefault(
        "securitySchemes", {}
    )["APIKeyHeader"] = {
        "type": "apiKey",
        "in": "header",
        "name": "X-API-Key",
    }

    for route_path, path in schema["paths"].items():
        for operation in path.values():
            if isinstance(operation, dict) and "responses" in operation:
                operation["security"] = [
                    {"APIKeyHeader": []}
                ] if route_path.startswith("/v1/") else []

    app.openapi_schema = schema
    return app.openapi_schema


app.openapi = custom_openapi


@app.get("/")
async def home():
    return {
        "message": "User Attribution Service is running",
        "service": "UAS",
        "version": "1.0.0",
    }


@app.get("/health/live")
async def health_live():
    return {"status": "alive"}


@app.get(
    "/health/ready",
    responses={
        503: {"description": "Service or database not ready"}
    },
)
async def health_ready():
    recovery_task = getattr(
        app.state, "recovery_task", None
    )

    if recovery_task is not None and recovery_task.done():
        if (
            recovery_task.cancelled()
            or recovery_task.exception() is not None
        ):
            raise HTTPException(
                status_code=503,
                detail="Job recovery unavailable",
            )

    if not await asyncio.to_thread(database_ready):
        raise HTTPException(
            status_code=503,
            detail="Job database unavailable",
        )

    return {"status": "ready"}
