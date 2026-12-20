"""
Lecture et normalisation des logs d'authentification Linux (auth.log / secure).

Deux formats d'horodatage sont gérés :
- classique : `Dec 14 02:14:05 web01 sshd[1234]: ...` (SANS année : à fournir) ;
- ISO 8601 (rsyslog récent) : `2026-12-14T02:14:05.123456+00:00 web01 sshd[1234]: ...`.

Une ligne que l'on ne comprend pas est ignorée mais comptée : un analyseur
doit dire ce qu'il n'a pas lu, sinon on croit à tort que « tout va bien ».
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from typing import Iterable

from soc_analyzer.models import Event, EventType

_HEADER = re.compile(
    r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)"
    r"\s+(?P<host>\S+)\s+(?P<proc>[^\s\[:]+)(?:\[\d+\])?:\s+(?P<msg>.*)$"
)

_SSH_FAILED = re.compile(
    r"^Failed (?P<method>\S+) for (?P<invalid>invalid user )?(?P<user>\S+) "
    r"from (?P<ip>\S+) port (?P<port>\d+)"
)
_SSH_INVALID = re.compile(r"^Invalid user (?P<user>\S*) from (?P<ip>\S+)(?: port (?P<port>\d+))?")
_SSH_ACCEPTED = re.compile(
    r"^Accepted (?P<method>\S+) for (?P<user>\S+) from (?P<ip>\S+) port (?P<port>\d+)"
)
_PAM_FAILURE = re.compile(r"^pam_unix\((?P<svc>sudo|su)(?:-l)?:auth\): authentication failure;")
# `\b` évite de confondre `user=` avec `ruser=` (l'utilisateur qui lance la commande).
_RUSER = re.compile(r"\bruser=(?P<v>\S*)")
_USER = re.compile(r"\buser=(?P<v>\S+)")

# Pare-feu (UFW, ou iptables avec un préfixe LOG contenant DROP / REJECT).
_FW_MARK = re.compile(r"UFW BLOCK|DROP|REJECT|Dropped|Denied", re.IGNORECASE)
_FW_SRC = re.compile(r"\bSRC=(?P<v>\S+)")
_FW_DST = re.compile(r"\bDST=(?P<v>\S+)")
_FW_PROTO = re.compile(r"\bPROTO=(?P<v>\S+)")
_FW_DPT = re.compile(r"\bDPT=(?P<v>\d+)")

# Si l'horodatage « recule » de plus de 6 mois, on est passé au 1er janvier.
_YEAR_ROLLOVER_GAP = timedelta(days=180)


@dataclass
class ParseResult:
    events: list[Event] = field(default_factory=list)
    total_lines: int = 0
    skipped_lines: int = 0


def _parse_timestamp(text: str, year: int) -> datetime | None:
    try:
        if text[0].isdigit():
            # Python < 3.11 ne comprend pas le « Z » final de l'ISO 8601.
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        return datetime.strptime(f"{year} {' '.join(text.split())}", "%Y %b %d %H:%M:%S")
    except ValueError:
        return None


def parse_line(line: str, year: int) -> Event | None:
    """Transforme une ligne de log en `Event`, ou renvoie None si elle n'est pas reconnue."""
    raw = line.strip()
    header = _HEADER.match(raw)
    if header is None:
        return None
    timestamp = _parse_timestamp(header["ts"], year)
    if timestamp is None:
        return None

    service, message = header["proc"], header["msg"]
    common = {"timestamp": timestamp, "host": header["host"], "service": service, "raw": raw}

    if service.startswith("sshd"):  # inclut « sshd-session » (OpenSSH >= 9.8)
        failed = _SSH_FAILED.match(message)
        if failed:
            return Event(
                type=EventType.SSH_FAILED_LOGIN,
                user=failed["user"],
                src_ip=failed["ip"],
                port=int(failed["port"]),
                method=failed["method"],
                invalid_user=bool(failed["invalid"]),
                **common,
            )
        invalid = _SSH_INVALID.match(message)
        if invalid:
            return Event(
                type=EventType.SSH_INVALID_USER,
                user=invalid["user"] or None,
                src_ip=invalid["ip"],
                port=int(invalid["port"]) if invalid["port"] else None,
                invalid_user=True,
                **common,
            )
        accepted = _SSH_ACCEPTED.match(message)
        if accepted:
            return Event(
                type=EventType.SSH_ACCEPTED,
                user=accepted["user"],
                src_ip=accepted["ip"],
                port=int(accepted["port"]),
                method=accepted["method"],
                **common,
            )
        return None

    if service in ("sudo", "su"):
        pam = _PAM_FAILURE.match(message)
        if pam:
            # Une tentative ratée produit aussi une ligne « FAILED SU » : on ne
            # lit que la ligne PAM pour ne pas compter deux fois le même échec.
            ruser = _RUSER.search(message)
            user = _USER.search(message)
            who = (ruser["v"] if ruser and ruser["v"] else None) or (user["v"] if user else None)
            kind = EventType.SUDO_AUTH_FAILURE if pam["svc"] == "sudo" else EventType.SU_AUTH_FAILURE
            return Event(type=kind, user=who, **common)

    if service == "kernel" and _FW_MARK.search(message):
        src, dpt = _FW_SRC.search(message), _FW_DPT.search(message)
        if src and dpt:  # les paquets ICMP n'ont pas de port : ignorés (comptés « skipped »)
            dst, proto = _FW_DST.search(message), _FW_PROTO.search(message)
            return Event(
                type=EventType.FIREWALL_BLOCK,
                src_ip=src["v"],
                dst_ip=dst["v"] if dst else None,
                dst_port=int(dpt["v"]),
                protocol=proto["v"] if proto else None,
                **common,
            )
    return None


def parse_lines(lines: Iterable[str], year: int) -> ParseResult:
    """Parse un flux de lignes ; gère le passage décembre -> janvier des logs sans année."""
    result = ParseResult()
    current_year = year
    last_ts: datetime | None = None

    for line in lines:
        if not line.strip():
            continue
        result.total_lines += 1
        event = parse_line(line, current_year)
        if event is None:
            result.skipped_lines += 1
            continue
        classic_format = line.lstrip()[:1].isalpha()
        if classic_format and last_ts is not None and event.timestamp < last_ts - _YEAR_ROLLOVER_GAP:
            current_year += 1
            event = parse_line(line, current_year) or event
        last_ts = event.timestamp
        result.events.append(event)
    return result
