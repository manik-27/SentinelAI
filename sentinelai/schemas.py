from __future__ import annotations

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field, field_validator

Severity = Literal["low", "medium", "high", "critical"]
EventType = Literal["auth_failure", "auth_success", "privilege_escalation", "process_execution", "network_anomaly", "malware_indicator", "api_abuse", "data_access", "access_denied"]


class EventInput(BaseModel):
    event_type: EventType
    timestamp: datetime
    source: str = Field(min_length=2, max_length=80)
    actor: str = Field(min_length=1, max_length=160)
    asset: str = Field(min_length=1, max_length=160)
    severity: Severity | None = None
    location: str | None = Field(default=None, max_length=120)
    ip: str | None = Field(default=None, max_length=64)
    indicator: str | None = Field(default=None, max_length=256)
    details: dict[str, str | int | float | bool] = Field(default_factory=dict)

    @field_validator("timestamp")
    @classmethod
    def timestamp_must_be_timezone_aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("timestamp must include a timezone")
        return value


class BatchInput(BaseModel):
    events: list[EventInput] = Field(min_length=1, max_length=500)


class LoginInput(BaseModel):
    username: str = Field(min_length=3, max_length=64)
    password: str = Field(min_length=12, max_length=256)


class UserInput(LoginInput):
    role: Literal["analyst", "admin"] = "analyst"


class NoteInput(BaseModel):
    body: str = Field(min_length=1, max_length=4000)


class IncidentUpdate(BaseModel):
    status: Literal["new", "investigating", "escalated", "contained", "resolved", "closed"] | None = None
    severity: Severity | None = None
    assignee: str | None = Field(default=None, max_length=64)


class AssistantRequest(BaseModel):
    question: str = Field(min_length=3, max_length=1000)
