"""Logique métier : analyser un texte de log et en stocker le résultat."""
from __future__ import annotations

from datetime import datetime, timezone
from typing import List

from sqlalchemy.orm import Session

from soc_analyzer.detectors import analyze
from soc_analyzer.models import Alert
from soc_analyzer.orm import AlertRow, AnalysisRow
from soc_analyzer.parser import ParseResult, parse_lines


def naive_utc(value: datetime) -> datetime:
    """Les logs ISO 8601 portent un fuseau, les logs syslog classiques non.

    On range tout en « UTC sans fuseau » : une seule convention en base, et PostgreSQL
    (colonne `timestamp without time zone`) ne convertit plus selon son propre réglage.
    """
    if value.tzinfo is not None:
        return value.astimezone(timezone.utc).replace(tzinfo=None)
    return value


def store_analysis(
    db: Session, filename: str, year: int, result: ParseResult, alerts: List[Alert]
) -> AnalysisRow:
    row = AnalysisRow(
        filename=filename[:255],
        year=year,
        total_lines=result.total_lines,
        events_parsed=len(result.events),
        skipped_lines=result.skipped_lines,
        alert_count=len(alerts),
        alerts=[
            AlertRow(
                rule=a.rule,
                severity=int(a.severity),
                description=a.description,
                first_seen=naive_utc(a.first_seen),
                last_seen=naive_utc(a.last_seen),
                count=a.count,
                src_ip=a.src_ip,
                user=a.user,
                details=a.details,
                evidence=a.evidence,
            )
            for a in alerts
        ],
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return row


def run_analysis(db: Session, text: str, filename: str, year: int) -> AnalysisRow:
    result = parse_lines(text.splitlines(), year)
    alerts = analyze(result.events)
    return store_analysis(db, filename, year, result, alerts)
