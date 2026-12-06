from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.app.api.v1.router import api_router
from backend.app.core.config import Settings, get_settings
from backend.app.core.logging import configure_logging
from backend.app.db.database import create_db_engine, init_db


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    active_settings = settings or get_settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        configure_logging(active_settings.log_level, active_settings.audit_log_path)
        if settings is None:
            init_db()
        else:
            temp_engine = create_db_engine(active_settings.database_url)
            init_db(temp_engine)
            temp_engine.dispose()
        yield

    application = FastAPI(
        title=active_settings.app_name,
        version=active_settings.app_version,
        description="Authorized Educational Web Application Security Assessment Framework",
        lifespan=lifespan,
    )
    application.include_router(api_router)

    @application.get("/", tags=["Root"], summary="Service overview")
    def root() -> dict[str, str]:
        return {
            "app": active_settings.app_name,
            "version": active_settings.app_version,
            "docs": "/docs",
            "health": "/api/v1/health",
        }

    return application


app = create_app()
