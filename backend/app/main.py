from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager
from app.config import settings
from app.db import engine, Base
from app.routers.logs import router as logs_router

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Lifespan manager that runs database initialisation on startup."""
    # Create DB tables if they don't already exist.
    # Note: Alembic migrations are standard for production updates, 
    # but Base.metadata.create_all is perfect for development bootstrapping.
    Base.metadata.create_all(bind=engine)
    yield

app = FastAPI(
    title=settings.APP_NAME,
    description="Backend API for AI-Powered Cybersecurity Log Analysis and Attack Reconstruction.",
    version="1.0.0",
    debug=settings.DEBUG,
    lifespan=lifespan
)

# CORS configuration to allow cross-origin requests from the React + Vite frontend
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Adjust for production (e.g., specific domain or frontend port)
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Register the logs and incident APIs
app.include_router(logs_router)

@app.get("/")
def read_root():
    """Health check root endpoint."""
    return {
        "status": "healthy",
        "app": settings.APP_NAME,
        "database": "connected"
    }
