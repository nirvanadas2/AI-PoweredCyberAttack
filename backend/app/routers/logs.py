from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Query, status
from sqlalchemy.orm import Session
from typing import List, Optional
from app.db import get_db
from app.models import logs as models
from app.schemas import logs as schemas
from app.services.parser import parse_csv_logs

router = APIRouter(prefix="/api", tags=["Logs & Incidents"])

@router.post("/logs/upload", response_model=schemas.UploadLogsResponse, status_code=status.HTTP_201_CREATED)
def upload_log_file(file: UploadFile = File(...), db: Session = Depends(get_db)):
    """
    Upload and parse a CSV file containing security logs.
    Saves parsed logs to the database.
    """
    if not file.filename.endswith('.csv'):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid file format. Only CSV files are supported."
        )

    try:
        contents = file.file.read()
    except Exception as e:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Could not read upload file: {str(e)}"
        )
    finally:
        file.file.close()

    entries, errors = parse_csv_logs(contents)
    if not entries and errors:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            detail=f"Failed to parse CSV headers or format: {errors[0]}"
        )

    # Build DB Model instances from Pydantic schemas
    db_entries = [models.LogEntry(**entry.model_dump()) for entry in entries]
    
    try:
        # bulk_save_objects is highly optimized for multi-row insertion
        db.bulk_save_objects(db_entries)
        db.commit()
    except Exception as e:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail=f"Database error while saving log records: {str(e)}"
        )

    return schemas.UploadLogsResponse(
        status="success",
        message=f"Successfully imported {len(db_entries)} log entries.",
        processed_count=len(db_entries),
        errors=errors
    )

@router.get("/logs", response_model=List[schemas.LogEntry])
def get_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=1000),
    severity: Optional[str] = None,
    source_ip: Optional[str] = None,
    destination_ip: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Retrieves a paginated list of parsed log records with optional filtering."""
    query = db.query(models.LogEntry)
    
    if severity:
        query = query.filter(models.LogEntry.severity == severity.upper())
    if source_ip:
        query = query.filter(models.LogEntry.source_ip == source_ip)
    if destination_ip:
        query = query.filter(models.LogEntry.destination_ip == destination_ip)

    # Order by timestamp descending (newest first)
    return query.order_by(models.LogEntry.timestamp.desc()).offset(skip).limit(limit).all()

@router.get("/incidents", response_model=List[schemas.Incident])
def get_incidents(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=100),
    severity: Optional[str] = None,
    status: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """Retrieves a list of identified security incidents/attack timelines."""
    query = db.query(models.Incident)
    
    if severity:
        query = query.filter(models.Incident.severity == severity.upper())
    if status:
        query = query.filter(models.Incident.status == status.upper())

    return query.order_by(models.Incident.created_at.desc()).offset(skip).limit(limit).all()

@router.post("/incidents", response_model=schemas.Incident, status_code=status.HTTP_201_CREATED)
def create_incident(incident: schemas.IncidentCreate, db: Session = Depends(get_db)):
    """Creates a new incident record manually or via detection workflows."""
    db_incident = models.Incident(**incident.model_dump())
    db.add(db_incident)
    db.commit()
    db.refresh(db_incident)
    return db_incident

@router.get("/incidents/{incident_id}", response_model=schemas.Incident)
def get_incident_by_id(incident_id: int, db: Session = Depends(get_db)):
    """Retrieves detailed record for a specific incident including related logs."""
    db_incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not db_incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID {incident_id} not found."
        )
    return db_incident

@router.patch("/incidents/{incident_id}", response_model=schemas.Incident)
def update_incident(
    incident_id: int, 
    incident_update: schemas.IncidentUpdate, 
    db: Session = Depends(get_db)
):
    """Updates status, severity, description, or AI summary of an incident."""
    db_incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not db_incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID {incident_id} not found."
        )
    
    update_data = incident_update.model_dump(exclude_unset=True)
    for key, value in update_data.items():
        if key in ['status', 'severity'] and value is not None:
            value = value.upper()
        setattr(db_incident, key, value)

    db.commit()
    db.refresh(db_incident)
    return db_incident

@router.post("/incidents/{incident_id}/logs", response_model=schemas.Incident)
def associate_logs_to_incident(
    incident_id: int,
    log_ids: List[int],
    db: Session = Depends(get_db)
):
    """Associates specific log entries to an incident timeline."""
    db_incident = db.query(models.Incident).filter(models.Incident.id == incident_id).first()
    if not db_incident:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Incident with ID {incident_id} not found."
        )
    
    # Bulk link log entries to this incident
    db.query(models.LogEntry).filter(models.LogEntry.id.in_(log_ids)).update(
        {models.LogEntry.incident_id: incident_id},
        synchronize_session=False
    )
    db.commit()
    db.refresh(db_incident)
    return db_incident
