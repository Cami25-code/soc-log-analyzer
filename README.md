# SOC Log Analyzer

Detects suspicious activity in Linux authentication logs (`auth.log` / `secure`) and firewall logs (UFW / iptables in `kern.log`).
Work in progress: step 1 = detection engine + CLI. API, PostgreSQL storage and dashboard come next.

## Detection rules

| Rule | Trigger (defaults) | Severity |
|---|---|---|
| `SSH_BRUTE_FORCE` | 5 failed logins from one IP in 1 min | MEDIUM / HIGH (>=20) / CRITICAL (>=100) |
| `USER_ENUMERATION` | 5 distinct usernames from one IP in 5 min | MEDIUM / HIGH (>=15) |
| `SUCCESS_AFTER_FAILURES` | successful login after 5+ failures in 10 min | CRITICAL |
| `OFF_HOURS_LOGIN` | successful login between 22:00 and 06:00 | MEDIUM |
| `PRIVILEGE_ESCALATION_ATTEMPT` | 3 failed sudo/su in 5 min | MEDIUM / HIGH (>=6) |
| `PORT_SCAN` | 10 distinct ports blocked by the firewall (UFW/iptables) from one IP in 1 min | MEDIUM / HIGH (>=50) |

Thresholds live in `Thresholds` (`soc_analyzer/detectors.py`).

## Usage

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pytest

python -m soc_analyzer generate-sample -o sample_auth.log
python -m soc_analyzer analyze sample_auth.log --year 2026
python -m soc_analyzer analyze sample_auth.log --year 2026 --format json --min-severity high
```

The sample log is **synthetic** (fixed seed) and uses RFC 5737 documentation IPs only.

## Design notes

- Parser reports lines it could not read instead of silently dropping them.
- Syslog timestamps have no year: pass `--year`; Dec -> Jan rollover is handled.
- Detection is stateless and deterministic: same log in, same alerts out.
- Python 3.9+.

## Limitations

- Single-host logs, rules based on fixed thresholds (no baselining).
- No GeoIP / threat-intel enrichment yet.

## Roadmap

PostgreSQL storage, FastAPI endpoints, dashboard, Docker.
