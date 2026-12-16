from __future__ import annotations

from datetime import datetime, timezone
from sqlalchemy import Boolean, Column, DateTime, Integer, String, Text

from database.db import Base


class PolicyAuditRecord(Base):
    __tablename__ = "policy_audit_records"

    id = Column(Integer, primary_key=True, index=True)
    policy_version = Column(Integer, nullable=False, index=True)
    active_mode = Column(String(20), nullable=False)
    minimum_allowed_mode = Column(String(20), nullable=False)
    migration_stage = Column(String(40), nullable=False)
    prev_policy_hash = Column(String(64), nullable=False)
    policy_hash = Column(String(64), nullable=False)
    updated_by = Column(String(100), nullable=False)
    reason = Column(Text, nullable=False)
    signature = Column(Text, nullable=False)
    created_at = Column(DateTime, default=lambda: datetime.now(timezone.utc))


class SecurityAlertRecord(Base):
    __tablename__ = "security_alert_records"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(String(50), nullable=False)
    event_type = Column(String(50), nullable=False, index=True)
    severity = Column(String(20), nullable=False)
    blocked = Column(Boolean, nullable=False)
    reason = Column(Text, nullable=False)
    policy_version = Column(Integer, nullable=False)
    requested_mode = Column(String(30), nullable=True)
    active_mode = Column(String(20), nullable=False)
    details_json = Column(Text, nullable=False, default="{}")
