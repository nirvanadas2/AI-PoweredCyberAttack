from sqlalchemy import Column, Integer, String, DateTime, Text, ForeignKey, func
from sqlalchemy.orm import relationship
from app.db import Base

class Incident(Base):
    """
    Represents an identified security incident or attack timeline, 
    potentially created or enriched by AI analysis.
    """
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    title = Column(String(255), nullable=False)
    description = Column(Text, nullable=True)
    severity = Column(String(50), default="MEDIUM", index=True)  # LOW, MEDIUM, HIGH, CRITICAL
    status = Column(String(50), default="OPEN", index=True)      # OPEN, INVESTIGATING, RESOLVED
    ai_analysis = Column(Text, nullable=True)                    # AI-generated report or timeline summary
    created_at = Column(DateTime, server_default=func.now())
    updated_at = Column(DateTime, server_default=func.now(), onupdate=func.now())

    # Bidirectional relationship with log entries
    logs = relationship("LogEntry", back_populates="incident")

class LogEntry(Base):
    """
    Represents an individual log entry parsed from firewall, IDS, or system logs.
    """
    __tablename__ = "log_entries"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime, nullable=False, index=True)
    source_ip = Column(String(50), nullable=True, index=True)
    destination_ip = Column(String(50), nullable=True, index=True)
    source_port = Column(Integer, nullable=True)
    destination_port = Column(Integer, nullable=True)
    protocol = Column(String(20), nullable=True)
    severity = Column(String(20), nullable=True, index=True)       # INFO, WARNING, ERROR, CRITICAL
    message = Column(Text, nullable=True)
    raw_data = Column(Text, nullable=True)                         # The complete original log line
    
    # Relationship with Incident
    incident_id = Column(Integer, ForeignKey("incidents.id", ondelete="SET NULL"), nullable=True)
    
    created_at = Column(DateTime, server_default=func.now())

    # Bidirectional relationship
    incident = relationship("Incident", back_populates="logs")
