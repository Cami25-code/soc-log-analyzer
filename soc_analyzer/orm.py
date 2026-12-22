"""Tables SQL. Les dataclasses `Event` / `Alert` (models.py) restent indépendantes de la base."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship

from soc_analyzer.db import Base


def _now() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class AnalysisRow(Base):
    """Une exécution de l'analyseur sur un fichier de log."""

    __tablename__ = "analyses"

    id: Mapped[int] = mapped_column(primary_key=True)
    filename: Mapped[str] = mapped_column(String(255))
    year: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=_now)
    total_lines: Mapped[int] = mapped_column(Integer)
    events_parsed: Mapped[int] = mapped_column(Integer)
    skipped_lines: Mapped[int] = mapped_column(Integer)
    alert_count: Mapped[int] = mapped_column(Integer)

    alerts: Mapped[List["AlertRow"]] = relationship(
        back_populates="analysis", cascade="all, delete-orphan", order_by="AlertRow.id"
    )


class AlertRow(Base):
    __tablename__ = "alerts"

    id: Mapped[int] = mapped_column(primary_key=True)
    analysis_id: Mapped[int] = mapped_column(ForeignKey("analyses.id", ondelete="CASCADE"), index=True)
    rule: Mapped[str] = mapped_column(String(64), index=True)
    severity: Mapped[int] = mapped_column(Integer, index=True)  # 1..4 : se compare et se trie en SQL
    description: Mapped[str] = mapped_column(Text)
    first_seen: Mapped[datetime] = mapped_column(DateTime)
    last_seen: Mapped[datetime] = mapped_column(DateTime)
    count: Mapped[int] = mapped_column(Integer)
    src_ip: Mapped[Optional[str]] = mapped_column(String(64), index=True, nullable=True)
    user: Mapped[Optional[str]] = mapped_column(String(255), nullable=True)
    details: Mapped[Dict[str, Any]] = mapped_column(JSON, default=dict)
    evidence: Mapped[List[str]] = mapped_column(JSON, default=list)

    analysis: Mapped["AnalysisRow"] = relationship(back_populates="alerts")
