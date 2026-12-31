from datetime import datetime, timezone

def utcnow_naive() -> datetime:
    """Current UTC time as naive datetime for existing DB columns."""
    return datetime.now(timezone.utc).replace(tzinfo=None)
