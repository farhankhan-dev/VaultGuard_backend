from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, EmailStr, Field


# --- Auth ---
class AuthRequest(BaseModel):
    email: EmailStr
    password: str = Field(..., min_length=8, max_length=128)


class TokenResponse(BaseModel):
    access_token: str
    token_type: Literal["bearer"] = "bearer"


# --- API Keys ---
class APIKeyCreate(BaseModel):
    label: str = Field(..., min_length=1, max_length=100)


class APIKeyCreatedResponse(BaseModel):
    id: UUID
    label: str
    api_key: str
    created_at: datetime


class APIKeyOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    label: str
    created_at: datetime


# --- Investigations ---
class InvestigationCreate(BaseModel):
    title: str = Field(..., min_length=1, max_length=200)
    threat_score: int = Field(..., ge=0, le=100)
    intruders: list[Any] | dict[str, Any] = Field(default_factory=list)
    timeline: list[Any] = Field(default_factory=list)
    rooms: dict[str, Any] | list[Any] = Field(default_factory=dict)


class InvestigationSummary(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    threat_score: int
    created_at: datetime


class InvestigationDetail(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    title: str
    threat_score: int
    intruders: Any
    timeline: Any
    rooms: Any
    created_at: datetime


# --- Live Log Ingest ---
class LogEvent(BaseModel):
    timestamp: datetime
    ip: str = Field(..., min_length=1, max_length=64)
    user: str = Field(..., min_length=1, max_length=320)
    action: str = Field(..., min_length=1, max_length=128)
    status: str = Field(..., min_length=1, max_length=64)
    resource: str = Field(..., min_length=1, max_length=512)
    session_id: str = Field(..., min_length=1, max_length=128)
    bytes_out: int | None = Field(default=None, ge=0)


class IngestResponse(BaseModel):
    accepted: int
    threat_score: int
    alerts_triggered: int
    rooms: dict[str, str]
