"""
AI Agent Platform - Main Entry Point

A comprehensive AI agent platform for autonomous task execution,
training, validation, and monitoring.
"""

from fastapi import FastAPI
from contextlib import asynccontextmanager

from app.api.routes import api_router
from app.core.state import app_state
from app.config.settings import get_settings

settings = get_settings()


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Application lifespan manager."""
    # Startup
    await app_state.initialize()
    yield
    # Shutdown
    await app_state.shutdown()


app = FastAPI(
    title="AI Agent Platform",
    description="Autonomous AI agent platform for task execution and training",
    version="0.1.0",
    lifespan=lifespan
)

app.include_router(api_router, prefix="/api/v1")


@app.get("/health")
async def health_check():
    """Health check endpoint."""
    return {"status": "healthy"}


if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
