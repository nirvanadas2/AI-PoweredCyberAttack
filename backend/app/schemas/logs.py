from datetime import datetime
from typing import List, Optional
from pydantic import BaseModel, ConfigDict

# --- LOG ENTRY SCHEMAS ---

class LogEntryBase(BaseModel):
    timestamp: datetime
    source_ip: Optional[str] = None
    destination_ip: Optional[str] = None
    source_port: Optional[int] = None
    destination_port: Optional[int] = None
    protocol: Optional[str] = None
    severity: Optional[str] = None
    message: Optional[str] = None
    raw_data: Optional[str] = None

class LogEntryCreate(LogEntryBase):
    pass

class LogEntry(LogEntryBase):
    id: int
    incident_id: Optional[int] = None
    created_at: datetime

    # Enable SQLAlchemy to Pydantic object loading
    model_config = ConfigDict(from_attributes=True)


# --- INCIDENT SCHEMAS ---

class IncidentBase(BaseModel):
    title: str
    description: Optional[str] = None
    severity: Optional[str] = "MEDIUM"  # LOW, MEDIUM, HIGH, CRITICAL
    status: Optional[str] = "OPEN"      # OPEN, INVESTIGATING, RESOLVED

class IncidentCreate(IncidentBase):
    pass

class IncidentUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None
    severity: Optional[str] = None
    status: Optional[str] = None
    ai_analysis: Optional[str] = None

class Incident(IncidentBase):
    id: int
    ai_analysis: Optional[str] = None
    created_at: datetime
    updated_at: datetime
    logs: List[LogEntry] = []

    model_config = ConfigDict(from_attributes=True)


# --- API RESPONSE SCHEMAS ---

class UploadLogsResponse(BaseModel):
    status: str
    message: str
    processed_count: int
    errors: List[str] = []
