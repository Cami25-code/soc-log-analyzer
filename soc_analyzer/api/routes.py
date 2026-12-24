from __future__ import annotations

from datetime import date
from typing import List, Literal, Optional

from fastapi import APIRouter, Depends, File, HTTPException, Query, Response, UploadFile
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from soc_analyzer.api.schemas import AlertOut, AnalysisDetail, AnalysisOut, SourceCount, StatsOut
from soc_analyzer.api.service import run_analysis
from soc_analyzer.db import get_db
from soc_analyzer.models import Severity
from soc_analyzer.orm import AlertRow, AnalysisRow
from soc_analyzer.sample import generate_sample_log

router = APIRouter(prefix="/api")

MAX_UPLOAD_BYTES = 10 * 1024 * 1024  # 10 Mo : un auth.log de plusieurs jours reste largement dessous


def alert_out(row: AlertRow) -> AlertOut:
    return AlertOut(
        id=row.id,
        analysis_id=row.analysis_id,
        rule=row.rule,
        severity=Severity(row.severity).name,
        description=row.description,
        first_seen=row.first_seen,
        last_seen=row.last_seen,
        duration_seconds=(row.last_seen - row.first_seen).total_seconds(),
        count=row.count,
        src_ip=row.src_ip,
        user=row.user,
        details=row.details or {},
        evidence=row.evidence or [],
    )


def detail_out(row: AnalysisRow) -> AnalysisDetail:
    base = AnalysisOut.model_validate(row)
    ordered = sorted(row.alerts, key=lambda a: (-a.severity, a.first_seen, a.id))
    return AnalysisDetail(**base.model_dump(), alerts=[alert_out(a) for a in ordered])


@router.post("/analyses", response_model=AnalysisDetail, status_code=201)
def create_analysis(
    file: UploadFile = File(...),
    year: Optional[int] = Query(None, ge=1970, le=2100, description="Année du log (syslog n'en contient pas)"),
    db: Session = Depends(get_db),
):
    data = file.file.read(MAX_UPLOAD_BYTES + 1)
    if len(data) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail=f"File too large (max {MAX_UPLOAD_BYTES} bytes)")
    if not data.strip():
        raise HTTPException(status_code=422, detail="Empty file")
    text = data.decode("utf-8", errors="replace")
    row = run_analysis(db, text, file.filename or "upload.log", year or date.today().year)
    return detail_out(row)


@router.post("/analyses/sample", response_model=AnalysisDetail, status_code=201)
def create_sample_analysis(db: Session = Depends(get_db)):
    """Analyse le log synthétique intégré : une démo sans avoir de fichier sous la main."""
    text = "\n".join(generate_sample_log()) + "\n"
    return detail_out(run_analysis(db, text, "sample_auth.log (synthetic)", 2026))


@router.get("/analyses", response_model=List[AnalysisOut])
def list_analyses(
    limit: int = Query(50, ge=1, le=200),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    stmt = select(AnalysisRow).order_by(AnalysisRow.id.desc()).limit(limit).offset(offset)
    return db.scalars(stmt).all()


@router.get("/analyses/{analysis_id}", response_model=AnalysisDetail)
def get_analysis(analysis_id: int, db: Session = Depends(get_db)):
    row = db.get(AnalysisRow, analysis_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    return detail_out(row)


@router.delete("/analyses/{analysis_id}", status_code=204)
def delete_analysis(analysis_id: int, db: Session = Depends(get_db)):
    row = db.get(AnalysisRow, analysis_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Analysis not found")
    db.delete(row)
    db.commit()
    return Response(status_code=204)


@router.get("/alerts", response_model=List[AlertOut])
def list_alerts(
    analysis_id: Optional[int] = None,
    rule: Optional[str] = None,
    src_ip: Optional[str] = None,
    min_severity: Optional[Literal["low", "medium", "high", "critical"]] = None,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    db: Session = Depends(get_db),
):
    stmt = select(AlertRow)
    if analysis_id is not None:
        stmt = stmt.where(AlertRow.analysis_id == analysis_id)
    if rule:
        stmt = stmt.where(AlertRow.rule == rule.upper())
    if src_ip:
        stmt = stmt.where(AlertRow.src_ip == src_ip)
    if min_severity:
        stmt = stmt.where(AlertRow.severity >= int(Severity[min_severity.upper()]))
    stmt = stmt.order_by(AlertRow.severity.desc(), AlertRow.first_seen, AlertRow.id).limit(limit).offset(offset)
    return [alert_out(a) for a in db.scalars(stmt).all()]


@router.get("/stats", response_model=StatsOut)
def stats(db: Session = Depends(get_db)):
    """Agrégats calculés en SQL (COUNT / GROUP BY), pas en Python."""
    by_severity = {
        Severity(sev).name: n
        for sev, n in db.execute(select(AlertRow.severity, func.count()).group_by(AlertRow.severity).order_by(AlertRow.severity.desc()))
    }
    by_rule = {
        rule: n
        for rule, n in db.execute(select(AlertRow.rule, func.count()).group_by(AlertRow.rule).order_by(func.count().desc(), AlertRow.rule))
    }
    top = db.execute(
        select(AlertRow.src_ip, func.count().label("n"))
        .where(AlertRow.src_ip.is_not(None))
        .group_by(AlertRow.src_ip)
        .order_by(func.count().desc(), AlertRow.src_ip)
        .limit(5)
    ).all()
    return StatsOut(
        analyses=db.scalar(select(func.count(AnalysisRow.id))) or 0,
        alerts=sum(by_severity.values()),
        by_severity=by_severity,
        by_rule=by_rule,
        top_sources=[SourceCount(src_ip=ip, alerts=n) for ip, n in top],
    )
