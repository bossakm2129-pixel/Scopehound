from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Optional

from pydantic import BaseModel, Field


class AssetType(str, Enum):
    DOMAIN = "domain"
    WILDCARD = "wildcard"
    URL = "url"
    CIDR = "cidr"
    UNKNOWN = "unknown"


class Asset(BaseModel):
    value: str
    type: AssetType = AssetType.UNKNOWN
    note: Optional[str] = None


class ProgramPolicy(BaseModel):
    name: str = "Unknown program"
    source_url: str = ""
    fetched_at: str = Field(
        default_factory=lambda: datetime.now(timezone.utc).isoformat()
    )
    description: str = ""
    in_scope: list[Asset] = Field(default_factory=list)
    out_of_scope: list[Asset] = Field(default_factory=list)
    allowed_methods: list[str] = Field(default_factory=list)
    conditional_methods: list[str] = Field(default_factory=list)
    prohibited_methods: list[str] = Field(default_factory=list)
    excluded_findings: list[str] = Field(default_factory=list)
    rate_limit: Optional[str] = None
    safe_harbour: Optional[str] = None
    raw_text: str = ""


class ScopeDecision(BaseModel):
    target: str
    allowed: bool
    reason: str
    matched_rule: Optional[str] = None
    needs_review: bool = False


class TestCard(BaseModel):
    test_id: str
    asset: str
    category: str
    skill_level: str
    risk_level: str
    objective: str
    evidence: list[str]
    stop_condition: str
    tools: list[str]
    policy_note: str
