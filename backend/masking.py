import re
from typing import Any

from schemas import LogEvent

_EMAIL_RE = re.compile(
    r"\b([A-Za-z0-9._%+-])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b"
)
_PREFIXED_ACCT_RE = re.compile(
    r"\b(acct|acc|account)[_-]?[A-Za-z0-9]{4,}\b", re.IGNORECASE
)
_DIGIT_ACCT_RE = re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{0,7}[\s-]?(\d{4})\b")


def mask_email(value: str) -> str:
    """Mask an email address, preserving first character and domain."""
    return _EMAIL_RE.sub(r"\1***@\2", value)


def mask_account_numbers(value: str) -> str:
    """Mask account numbers and card-like digit sequences."""
    masked = _PREFIXED_ACCT_RE.sub("[REDACTED_ACCT]", value)
    masked = _DIGIT_ACCT_RE.sub(r"****\1", masked)
    return masked


def mask_username(value: str) -> str:
    """Mask a username or email identifier before processing or broadcasting."""
    stripped = value.strip()
    if not stripped:
        return "***"
    if "@" in stripped and _EMAIL_RE.search(stripped):
        return mask_email(stripped)
    if len(stripped) <= 2:
        return stripped[0] + "***"
    return stripped[0] + "***" + stripped[-1]


def mask_text(value: str) -> str:
    """Mask embedded emails and account numbers in free-form strings."""
    return mask_account_numbers(mask_email(value))


def mask_log_event(event: LogEvent) -> dict[str, Any]:
    """Return a PII-masked dictionary representation of a LogEvent."""
    return {
        "timestamp": event.timestamp.isoformat(),
        "ip": event.ip,
        "user": mask_username(mask_account_numbers(event.user)),
        "action": mask_text(event.action),
        "status": event.status,
        "resource": mask_text(event.resource),
        "session_id": event.session_id,
        "bytes_out": event.bytes_out,
    }
