# SOC Log Analyzer

[![CI](https://github.com/Cami25-code/soc-log-analyzer/actions/workflows/ci.yml/badge.svg)](https://github.com/Cami25-code/soc-log-analyzer/actions/workflows/ci.yml)

Detects suspicious activity in Linux authentication logs (`auth.log` / `secure`) and firewall logs (UFW / iptables in `kern.log`), stores the results in PostgreSQL and exposes them through a REST API.

Work in progress: detection engine, CLI, storage, API and dashboard are done.

## Detection rules

| Rule | Trigger (defaults) | Severity |
|---|---|---|
| `SSH_BRUTE_FORCE` | 5 failed logins from one IP in 1 min | MEDIUM / HIGH (>=20) / CRITICAL (>=100) |
| `USER_ENUMERATION` | 5 distinct usernames from one IP in 5 min | MEDIUM / HIGH (>=15) |
| `SUCCESS_AFTER_FAILURES` | successful login after 5+ failures in 10 min | CRITICAL |
| `OFF_HOURS_LOGIN` | successful login between 22:00 and 06:00 | MEDIUM |
| `PRIVILEGE_ESCALATION_ATTEMPT` | 3 failed sudo/su in 5 min | MEDIUM / HIGH (>=6) |
| `PORT_SCAN` | 10 distinct ports blocked by the firewall from one IP in 1 min | MEDIUM / HIGH (>=50) |

Thresholds live in `Thresholds` (`soc_analyzer/detectors.py`).

## Quick start

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest
```

### CLI

```bash
python -m soc_analyzer generate-sample -o sample_auth.log
python -m soc_analyzer analyze sample_auth.log --year 2026
python -m soc_analyzer analyze sample_auth.log --year 2026 --format json --min-severity high
```

### API (Docker + PostgreSQL)

```bash
docker compose up --build
curl -F "file=@sample_auth.log" "http://localhost:8001/api/analyses?year=2026"
curl http://localhost:8001/api/stats
```

Dashboard: <http://localhost:8001/> (select *Run built-in sample* for a demo). Interactive API docs: <http://localhost:8001/docs>. Without Docker, the API uses SQLite by default; set `DATABASE_URL` to use PostgreSQL:

```bash
uvicorn soc_analyzer.api.app:app --reload
```

| Method | Endpoint | Description |
|---|---|---|
| POST | `/api/analyses?year=` | Upload a log file (multipart `file`), analyze it, store the alerts |
| POST | `/api/analyses/sample` | Analyze the built-in synthetic log (demo, no file needed) |
| GET | `/api/analyses` | List analyses (`limit`, `offset`), newest first |
| GET | `/api/analyses/{id}` | One analysis with its alerts, most severe first |
| DELETE | `/api/analyses/{id}` | Delete an analysis and its alerts |
| GET | `/api/alerts` | Filter by `analysis_id`, `rule`, `src_ip`, `min_severity` |
| GET | `/api/stats` | Counts by severity and rule, top 5 source IPs (SQL aggregates) |
| GET | `/health` | Liveness check |

The sample log is **synthetic** (fixed seed) and uses RFC 5737 documentation IPs only.

## Design notes

- Parser reports lines it could not read instead of silently dropping them.
- Syslog timestamps have no year: pass `year`; Dec -> Jan rollover is handled.
- Detection is stateless and deterministic: same log in, same alerts out.
- Timestamps are stored as naive UTC; classic syslog lines carry no timezone and are stored as written.
- Tests run on in-memory SQLite locally and on a real PostgreSQL 16 service in CI.
- Python 3.9+ (Pydantic/SQLAlchemy schemas use `Optional[...]`, not `X | None`).

## Security and limitations

- **No authentication yet**: do not expose the API publicly as is. Planned: API key or JWT.
- The dashboard shows log evidence as text only (no `innerHTML`, enforced by a test) under a strict Content-Security-Policy.
- Uploads are limited to 10 MB and decoded as UTF-8 with replacement characters.
- Single-host logs, fixed thresholds (no baselining), no GeoIP / threat-intel enrichment.
- Tables are created at startup (`create_all`); no migrations (Alembic) yet.

## Roadmap

Authentication, Alembic migrations, final bilingual README.
