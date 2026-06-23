from app.db import Base
from app.models.logs import LogEntry, Incident

# Expose models for easier importing and discovery by Alembic/SQLAlchemy metadata
__all__ = ["Base", "LogEntry", "Incident"]
