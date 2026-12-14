"""Data models shared across the triage pipeline."""

from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field, field_validator


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


class Verdict(str, Enum):
    BENIGN = "benign"
    SUSPICIOUS = "suspicious"
    MALICIOUS = "malicious"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class ActionType(str, Enum):
    ADD_TO_WATCHLIST = "add_to_watchlist"
    NOTIFY_USER = "notify_user"
    REVOKE_SESSIONS = "revoke_sessions"
    DISABLE_USER = "disable_user"
    BLOCK_IP = "block_ip"


class Alert(BaseModel):
    """A normalized alert. Every free-text field is treated as attacker-controlled."""

    alert_id: str
    source: str
    rule_name: str
    timestamp: datetime
    user: str | None = None
    src_ip: str | None = None
    hostname: str | None = None
    country: str | None = None
    user_agent: str | None = None
    description: str | None = None
    raw: dict[str, Any] = Field(default_factory=dict)


class ProposedAction(BaseModel):
    action: ActionType
    target: str = Field(min_length=1, max_length=256)
    reason: str = Field(min_length=1, max_length=1000)


class TriageDecision(BaseModel):
    """What the model must return. Validated before anything else happens."""

    verdict: Verdict
    severity: Severity
    confidence: float = Field(ge=0.0, le=1.0)
    summary: str = Field(min_length=1, max_length=2000)
    evidence: list[str] = Field(default_factory=list, max_length=20)
    mitre_techniques: list[str] = Field(default_factory=list, max_length=10)
    recommended_actions: list[ProposedAction] = Field(default_factory=list, max_length=5)

    @field_validator("mitre_techniques")
    @classmethod
    def _technique_ids(cls, values: list[str]) -> list[str]:
        import re

        pattern = re.compile(r"^T\d{4}(\.\d{3})?$")
        return [v for v in values if pattern.match(v)]


class ActionStatus(str, Enum):
    AUTO_EXECUTED = "auto_executed"
    PENDING_APPROVAL = "pending_approval"
    APPROVED = "approved"
    REJECTED = "rejected"
    BLOCKED_BY_POLICY = "blocked_by_policy"
    EXPIRED = "expired"
    FAILED = "failed"


class ActionRecord(BaseModel):
    action_id: str
    case_id: str
    action: ActionType
    target: str
    reason: str
    status: ActionStatus
    policy_notes: list[str] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=utcnow)
    decided_by: str | None = None
    decided_at: datetime | None = None
    result: str | None = None


class Case(BaseModel):
    case_id: str
    alert: Alert
    enrichment: dict[str, Any] = Field(default_factory=dict)
    decision: TriageDecision | None = None
    needs_human_review: bool = False
    review_reasons: list[str] = Field(default_factory=list)
    injection_suspected: bool = False
    actions: list[ActionRecord] = Field(default_factory=list)
    agent_steps: int = 0
    model: str = ""
    created_at: datetime = Field(default_factory=utcnow)
