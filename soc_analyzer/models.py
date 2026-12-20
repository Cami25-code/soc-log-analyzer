"""
Modèles de données du pipeline.

- `Event` : un fait normalisé, extrait d'UNE ligne de log (« échec de connexion SSH »).
- `Alert` : une conclusion tirée de PLUSIEURS événements (« 60 échecs en 90 s : brute-force »).

Analogie : l'événement est une empreinte relevée sur la scène de crime,
l'alerte est la conclusion de l'enquêteur après avoir recoupé les empreintes.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum, IntEnum
from typing import Any


class EventType(str, Enum):
    SSH_FAILED_LOGIN = "ssh_failed_login"
    SSH_INVALID_USER = "ssh_invalid_user"
    SSH_ACCEPTED = "ssh_accepted"
    SUDO_AUTH_FAILURE = "sudo_auth_failure"
    SU_AUTH_FAILURE = "su_auth_failure"
    FIREWALL_BLOCK = "firewall_block"


class Severity(IntEnum):
    """IntEnum : les niveaux se comparent et se trient (CRITICAL > HIGH > ...)."""

    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    host: str
    service: str
    type: EventType
    user: str | None = None
    src_ip: str | None = None
    port: int | None = None
    method: str | None = None  # password, publickey...
    invalid_user: bool = False  # le compte n'existe pas sur la machine
    raw: str = ""  # ligne d'origine, conservée comme preuve
    dst_ip: str | None = None  # pare-feu : machine visée
    dst_port: int | None = None  # pare-feu : port visé
    protocol: str | None = None  # pare-feu : TCP / UDP


@dataclass
class Alert:
    rule: str
    severity: Severity
    description: str
    first_seen: datetime
    last_seen: datetime
    # Taille de la preuve : nombre d'événements (brute-force, privilèges)
    # ou nombre de comptes distincts testés (énumération).
    count: int
    src_ip: str | None = None
    user: str | None = None
    details: dict[str, Any] = field(default_factory=dict)
    evidence: list[str] = field(default_factory=list)  # quelques lignes brutes

    @property
    def duration_seconds(self) -> float:
        return (self.last_seen - self.first_seen).total_seconds()

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule": self.rule,
            "severity": self.severity.name,
            "description": self.description,
            "first_seen": self.first_seen.isoformat(),
            "last_seen": self.last_seen.isoformat(),
            "duration_seconds": self.duration_seconds,
            "count": self.count,
            "src_ip": self.src_ip,
            "user": self.user,
            "details": self.details,
            "evidence": self.evidence,
        }
