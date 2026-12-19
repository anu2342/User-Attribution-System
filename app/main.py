
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.openapi.utils import get_openapi

from app.api.routes import router
from app.database.jobs import initialize_database
from app.workers.worker import recover_pending_jobs


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()

    await recover_pending_jobs()

    yield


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

    for path in schema["paths"].values():
        for operation in path.values():
            if isinstance(operation, dict) and "responses" in operation:
                operation["security"] = [
                    {"APIKeyHeader": []}
                ]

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


@app.get("/health/ready")
async def health_ready():
    return {"status": "ready"}
