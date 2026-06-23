import io
import pandas as pd
from datetime import datetime
from typing import List, Dict, Any, Tuple
from app.schemas.logs import LogEntryCreate

# Maps common column headers in security/firewall/IDS logs to database fields
COLUMN_MAPPINGS = {
    'timestamp': ['timestamp', 'time', 'date_time', 'datetime', 'date'],
    'source_ip': ['source_ip', 'src_ip', 'source', 'src', 'sourceip', 'srcip'],
    'destination_ip': ['destination_ip', 'dest_ip', 'dst_ip', 'destination', 'dst', 'destinationip', 'dstip'],
    'source_port': ['source_port', 'src_port', 'sport', 'sourceport', 'srcport'],
    'destination_port': ['destination_port', 'dest_port', 'dst_port', 'dport', 'destinationport', 'dstport'],
    'protocol': ['protocol', 'proto', 'protocol_type'],
    'severity': ['severity', 'level', 'status', 'type', 'priority'],
    'message': ['message', 'msg', 'info', 'description', 'summary', 'activity'],
}

def parse_csv_logs(file_content: bytes) -> Tuple[List[LogEntryCreate], List[str]]:
    """
    Parses a CSV file stream into a list of LogEntryCreate schemas.
    Automatically standardizes header names using synonyms.
    
    Returns:
        Tuple: (list of parsed LogEntryCreate objects, list of processing/parsing warnings/errors)
    """
    parsed_entries: List[LogEntryCreate] = []
    errors: List[str] = []

    try:
        # Load CSV using Pandas
        df = pd.read_csv(io.BytesIO(file_content))
    except Exception as e:
        return [], [f"Failed to read CSV formatting: {str(e)}"]

    # Normalize df headers: lowercase and stripped of outer whitespace
    df.columns = [str(col).lower().strip() for col in df.columns]

    # Map DataFrame columns to target schema variables
    mapped_columns: Dict[str, str] = {}
    for standard_col, synonyms in COLUMN_MAPPINGS.items():
        for synonym in synonyms:
            if synonym in df.columns:
                mapped_columns[synonym] = standard_col
                break

    # We must have at least a timestamp to define a log timeline
    if 'timestamp' not in mapped_columns.values():
        return [], ["Invalid CSV. Missing a timestamp column (e.g. 'timestamp', 'time', 'datetime')."]

    df_mapped = df.rename(columns=mapped_columns)

    for index, row in df_mapped.iterrows():
        try:
            # 1. Parse and validate timestamp
            raw_ts = row.get('timestamp')
            if pd.isna(raw_ts):
                errors.append(f"Row {index + 2}: Missing timestamp, skipped.")
                continue
            
            # Let pandas infer and parse datetime format
            ts = pd.to_datetime(raw_ts)
            if pd.isna(ts):
                errors.append(f"Row {index + 2}: Invalid datetime format '{raw_ts}', skipped.")
                continue

            # 2. Safely parse ports
            src_port = None
            dest_port = None
            
            if pd.notna(row.get('source_port')):
                try:
                    src_port = int(float(row.get('source_port')))
                except ValueError:
                    pass

            if pd.notna(row.get('destination_port')):
                try:
                    dest_port = int(float(row.get('destination_port')))
                except ValueError:
                    pass

            # 3. Create schema representation
            entry_dict = {
                'timestamp': ts.to_pydatetime(),
                'source_ip': str(row.get('source_ip')).strip() if pd.notna(row.get('source_ip')) else None,
                'destination_ip': str(row.get('destination_ip')).strip() if pd.notna(row.get('destination_ip')) else None,
                'source_port': src_port,
                'destination_port': dest_port,
                'protocol': str(row.get('protocol')).strip().upper() if pd.notna(row.get('protocol')) else None,
                'severity': str(row.get('severity')).strip().upper() if pd.notna(row.get('severity')) else "INFO",
                'message': str(row.get('message')).strip() if pd.notna(row.get('message')) else None,
                'raw_data': row.to_json()  # Keep a JSON copy of all column values for the row
            }

            parsed_entries.append(LogEntryCreate(**entry_dict))
        except Exception as e:
            errors.append(f"Row {index + 2}: Failed to parse: {str(e)}")

    return parsed_entries, errors
