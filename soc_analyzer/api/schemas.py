"""Schémas de réponse (Pydantic v2). `Optional[...]` plutôt que `X | None` : Pydantic évalue
les annotations à l'exécution, et la syntaxe `|` casse sous Python 3.9."""
from __future__ import annotations

from datetime import datetime
from typing import Any, Dict, List, Optional

from pydantic import BaseModel, ConfigDict


class AlertOut(BaseModel):
    id: int
    analysis_id: int
    rule: str
    severity: str
    description: str
    first_seen: datetime
    last_seen: datetime
    duration_seconds: float
    count: int
    src_ip: Optional[str] = None
    user: Optional[str] = None
    details: Dict[str, Any]
    evidence: List[str]


class AnalysisOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    filename: str
    year: int
    created_at: datetime
    total_lines: int
    events_parsed: int
    skipped_lines: int
    alert_count: int


class AnalysisDetail(AnalysisOut):
    alerts: List[AlertOut]


class SourceCount(BaseModel):
    src_ip: str
    alerts: int


class StatsOut(BaseModel):
    analyses: int
    alerts: int
    by_severity: Dict[str, int]
    by_rule: Dict[str, int]
    top_sources: List[SourceCount]
