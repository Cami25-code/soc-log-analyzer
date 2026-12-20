"""
Générateur de logs SYNTHÉTIQUES pour tester et démontrer l'analyseur.

Aucune donnée réelle : tout est fabriqué, de façon reproductible (graine fixe).
Les adresses IP viennent des plages réservées à la documentation (RFC 5737 :
192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), qui ne désignent jamais une
vraie machine : on ne risque pas d'incriminer quelqu'un par erreur.

Scénarios injectés, sur fond de trafic normal (journée du 14 décembre) :
  02:14  brute-force SSH rapide             203.0.113.45   -> SSH_BRUTE_FORCE (HIGH)
  03:12  connexion nocturne de « bob »      192.0.2.10     -> OFF_HOURS_LOGIN (MEDIUM)
  09:30  énumération lente de comptes       198.51.100.23  -> USER_ENUMERATION (HIGH)
  11:00  échecs puis connexion réussie      192.0.2.77     -> SSH_BRUTE_FORCE (MEDIUM)
                                                              + SUCCESS_AFTER_FAILURES (CRITICAL)
  15:20  échecs de sudo répétés pour « bob »               -> PRIVILEGE_ESCALATION_ATTEMPT (MEDIUM)
  04:10  scan de 60 ports (pare-feu UFW)    203.0.113.99   -> PORT_SCAN (HIGH)
  13:00  robot qui insiste sur un seul port 192.0.2.50     -> aucune alerte (bruit)
"""
from __future__ import annotations

import itertools
import random
from datetime import datetime, timedelta

HOST = "web01"
_ENUMERATED_USERS = [
    "oracle", "postgres", "git", "jenkins", "nagios", "ftp", "mysql", "tomcat", "guest",
    "support", "user", "www", "web", "dev", "test1", "admin1", "backup", "samba",
    "zabbix", "redis", "kafka", "elastic", "ansible", "vagrant", "pi",
]


_SCANNED_PORTS = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 3306, 3389, 5432, 5900, 8080] + list(
    range(8000, 8042)
)  # 60 ports


def _ufw_block(ts: datetime, src: str, dport: int, spt: int, ident: int) -> tuple[datetime, str]:
    """Une ligne de pare-feu UFW (paquet TCP SYN bloqué), format réel du noyau Linux."""
    uptime = 259200 + ts.hour * 3600 + ts.minute * 60 + ts.second + ts.microsecond / 1e6
    line = (
        f"{_stamp(ts)} {HOST} kernel: [{uptime:12.6f}] [UFW BLOCK] IN=eth0 OUT= "
        f"MAC=02:00:00:00:00:01:02:00:00:00:00:02:08:00 SRC={src} DST=192.0.2.1 LEN=44 "
        f"TOS=0x00 PREC=0x00 TTL=52 ID={ident} PROTO=TCP SPT={spt} DPT={dport} "
        f"WINDOW=1024 RES=0x00 SYN URGP=0"
    )
    return ts, line


def _stamp(ts: datetime) -> str:
    # Format syslog classique : le jour est complété par une espace (« Dec  5 »).
    return f"{ts:%b} {ts.day:2d} {ts:%H:%M:%S}"


def generate_sample_log(seed: int = 42, year: int = 2026) -> list[str]:
    rng = random.Random(seed)
    day = datetime(year, 12, 14)
    pids = itertools.count(1000)
    entries: list[tuple[datetime, str]] = []

    def add(ts: datetime, proc: str, message: str) -> None:
        entries.append((ts, f"{_stamp(ts)} {HOST} {proc}[{next(pids)}]: {message}"))

    def port() -> int:
        return rng.randint(32768, 60999)

    def failed(ts, user, ip, invalid=False):
        who = f"invalid user {user}" if invalid else user
        if invalid:
            add(ts, "sshd", f"Invalid user {user} from {ip} port {port()}")
        add(ts, "sshd", f"Failed password for {who} from {ip} port {port()} ssh2")

    # --- Trafic normal : connexions de journée depuis le réseau interne ---
    for _ in range(40):
        ts = day + timedelta(seconds=rng.randint(8 * 3600, 18 * 3600))
        user = rng.choice(["alice", "bob"])
        add(ts, "sshd", f"Accepted password for {user} from 192.0.2.10 port {port()} ssh2")
    for _ in range(6):  # fautes de frappe isolées : ne doivent déclencher aucune alerte
        ts = day + timedelta(seconds=rng.randint(8 * 3600, 18 * 3600))
        failed(ts, "alice", "192.0.2.10")

    # --- Brute-force rapide : 60 essais en ~90 s sur 4 comptes courants ---
    start = day + timedelta(hours=2, minutes=14)
    targets = ["root", "admin", "ubuntu", "test"]
    for i in range(60):
        user = targets[i % len(targets)]
        failed(start + timedelta(seconds=i * 1.5), user, "203.0.113.45", invalid=(user != "root"))

    # --- Connexion nocturne par clé ---
    add(
        day + timedelta(hours=3, minutes=12, seconds=9),
        "sshd",
        f"Accepted publickey for bob from 192.0.2.10 port {port()} ssh2: RSA SHA256:Zq0demoFingerprint",
    )

    # --- Énumération lente : 25 comptes, un essai toutes les 20 s (sous le radar du brute-force) ---
    start = day + timedelta(hours=9, minutes=30)
    for i, user in enumerate(_ENUMERATED_USERS):
        failed(start + timedelta(seconds=i * 20), user, "198.51.100.23", invalid=True)

    # --- Compte compromis : 8 échecs sur « deploy », puis succès ---
    start = day + timedelta(hours=11)
    for i in range(8):
        failed(start + timedelta(seconds=i * 5), "deploy", "192.0.2.77")
    add(start + timedelta(seconds=55), "sshd", f"Accepted password for deploy from 192.0.2.77 port {port()} ssh2")

    # --- Échecs de sudo répétés ---
    start = day + timedelta(hours=15, minutes=20)
    for i in range(4):
        ts = start + timedelta(seconds=i * 25)
        add(
            ts,
            "sudo",
            "pam_unix(sudo:auth): authentication failure; logname=bob uid=1001 euid=0 "
            "tty=/dev/pts/0 ruser=bob rhost=  user=bob",
        )

    # --- Scan de ports : 60 ports sondés en 30 s (pare-feu UFW) ---
    ident = itertools.count(1)
    start = day + timedelta(hours=4, minutes=10)
    for i, dport in enumerate(_SCANNED_PORTS):
        entries.append(_ufw_block(start + timedelta(seconds=i * 0.5), "203.0.113.99", dport, port(), next(ident)))

    # --- Bruit : un robot insiste sur telnet (même port, pas un scan) + blocages isolés ---
    start = day + timedelta(hours=13)
    for i in range(15):
        entries.append(_ufw_block(start + timedelta(seconds=i * 4), "192.0.2.50", 23, port(), next(ident)))
    for _ in range(8):
        ts = day + timedelta(seconds=rng.randint(0, 86399))
        src = f"198.51.100.{rng.randint(100, 200)}"
        entries.append(_ufw_block(ts, src, rng.choice([22, 445, 3389]), port(), next(ident)))

    entries.sort(key=lambda item: item[0])  # tri stable : l'ordre d'insertion départage les égalités
    return [line for _, line in entries]
