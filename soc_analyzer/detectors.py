"""
Moteur de détection : règles appliquées aux événements normalisés.

Principe commun : la FENÊTRE GLISSANTE. Pour chaque source (une IP, un compte),
on regarde les événements des N dernières secondes ; si la fenêtre dépasse le
seuil, c'est une rafale. Les rafales qui se chevauchent sont fusionnées en UNE
alerte (sinon un brute-force de 60 tentatives produirait 56 alertes).

Analogie : un videur de boîte de nuit qui regarde « combien de fois cette
personne s'est présentée dans la dernière minute », et non « depuis le début
de la soirée ».

Les seuils sont réunis dans `Thresholds` : un SOC les règle selon son contexte
(un bastion d'administration et un serveur web exposé n'ont pas le même bruit).
"""
from __future__ import annotations

from bisect import bisect_left
from collections import defaultdict, deque
from dataclasses import dataclass
from datetime import timedelta
from typing import Callable, Iterable

from soc_analyzer.models import Alert, Event, EventType, Severity

MAX_EVIDENCE = 5  # lignes brutes conservées par alerte


@dataclass(frozen=True)
class Thresholds:
    # SSH_BRUTE_FORCE : N échecs depuis une même IP dans la fenêtre
    brute_force_attempts: int = 5
    brute_force_window: timedelta = timedelta(minutes=1)
    brute_force_high: int = 20
    brute_force_critical: int = 100
    # USER_ENUMERATION : N comptes distincts testés depuis une même IP
    enumeration_users: int = 5
    enumeration_window: timedelta = timedelta(minutes=5)
    enumeration_high: int = 15
    # SUCCESS_AFTER_FAILURES : connexion réussie après N échecs de la même IP
    success_after_failures: int = 5
    success_after_window: timedelta = timedelta(minutes=10)
    # PRIVILEGE_ESCALATION_ATTEMPT : N échecs sudo/su pour un même compte
    privesc_failures: int = 3
    privesc_window: timedelta = timedelta(minutes=5)
    privesc_high: int = 6
    # OFF_HOURS_LOGIN : connexion réussie entre 22h (inclus) et 6h (exclu)
    off_hours_start: int = 22
    off_hours_end: int = 6
    # PORT_SCAN : N ports DISTINCTS bloqués par le pare-feu depuis une même IP
    portscan_ports: int = 10
    portscan_window: timedelta = timedelta(minutes=1)
    portscan_high: int = 50


def _evidence(events: Iterable[Event]) -> list[str]:
    return [e.raw for e in list(events)[:MAX_EVIDENCE]]


def _bursts(
    events: list[Event],
    window: timedelta,
    is_hit: Callable[[deque], bool],
) -> list[list[Event]]:
    """Détecte les rafales par fenêtre glissante (événements triés par date)."""
    bursts: list[list[Event]] = []
    current: list[Event] | None = None
    in_window: deque = deque()

    for event in events:
        in_window.append(event)
        while event.timestamp - in_window[0].timestamp > window:
            in_window.popleft()
        if is_hit(in_window):
            if current is None:
                current = list(in_window)  # la rafale commence au 1er événement de la fenêtre
            else:
                current.append(event)
        elif current is not None:
            bursts.append(current)
            current = None
    if current is not None:
        bursts.append(current)
    return bursts


def _group_by(events: Iterable[Event], key: Callable[[Event], str | None]) -> dict[str, list[Event]]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        k = key(event)
        if k:
            groups[k].append(event)
    return groups


def detect_ssh_brute_force(events: list[Event], t: Thresholds) -> list[Alert]:
    """Beaucoup d'échecs de connexion SSH depuis une même IP en peu de temps.

    On ne compte que les `SSH_FAILED_LOGIN` : pour un compte inexistant, sshd écrit
    aussi une ligne « Invalid user », et compter les deux doublerait les tentatives.
    """
    failures = [e for e in events if e.type is EventType.SSH_FAILED_LOGIN]
    alerts = []
    for ip, ip_events in _group_by(failures, lambda e: e.src_ip).items():
        for burst in _bursts(ip_events, t.brute_force_window, lambda w: len(w) >= t.brute_force_attempts):
            count = len(burst)
            if count >= t.brute_force_critical:
                severity = Severity.CRITICAL
            elif count >= t.brute_force_high:
                severity = Severity.HIGH
            else:
                severity = Severity.MEDIUM
            users = sorted({e.user for e in burst if e.user})
            first, last = burst[0].timestamp, burst[-1].timestamp
            seconds = int((last - first).total_seconds())
            alerts.append(
                Alert(
                    rule="SSH_BRUTE_FORCE",
                    severity=severity,
                    description=f"{count} failed SSH logins from {ip} in {seconds}s",
                    first_seen=first,
                    last_seen=last,
                    count=count,
                    src_ip=ip,
                    details={"targeted_users": users[:10]},
                    evidence=_evidence(burst),
                )
            )
    return alerts


def detect_user_enumeration(events: list[Event], t: Thresholds) -> list[Alert]:
    """Une même IP teste de nombreux comptes différents (énumération / password spraying).

    Attaque « lente » : peu d'essais par minute, donc invisible pour la règle
    brute-force, mais le nombre de comptes distincts la trahit.
    """
    attempts = [
        e for e in events if e.type in (EventType.SSH_FAILED_LOGIN, EventType.SSH_INVALID_USER) and e.user
    ]
    alerts = []
    for ip, ip_events in _group_by(attempts, lambda e: e.src_ip).items():
        hit = lambda w: len({e.user for e in w}) >= t.enumeration_users  # noqa: E731
        for burst in _bursts(ip_events, t.enumeration_window, hit):
            users = sorted({e.user for e in burst if e.user})
            severity = Severity.HIGH if len(users) >= t.enumeration_high else Severity.MEDIUM
            alerts.append(
                Alert(
                    rule="USER_ENUMERATION",
                    severity=severity,
                    description=f"{len(users)} distinct accounts probed from {ip}",
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(users),
                    src_ip=ip,
                    details={"distinct_users": len(users), "sample_users": users[:10]},
                    evidence=_evidence(burst),
                )
            )
    return alerts


def detect_success_after_failures(events: list[Event], t: Thresholds) -> list[Alert]:
    """Connexion RÉUSSIE juste après une série d'échecs de la même IP : compte probablement compromis.

    C'est l'alerte la plus grave : l'attaquant n'est plus à la porte, il est entré.
    """
    failures_by_ip = _group_by(
        (e for e in events if e.type is EventType.SSH_FAILED_LOGIN), lambda e: e.src_ip
    )
    stamps = {ip: [e.timestamp for e in evs] for ip, evs in failures_by_ip.items()}  # triés
    alerts = []
    for login in events:
        if login.type is not EventType.SSH_ACCEPTED or login.src_ip not in stamps:
            continue
        times = stamps[login.src_ip]
        low = bisect_left(times, login.timestamp - t.success_after_window)
        high = bisect_left(times, login.timestamp)
        prior = failures_by_ip[login.src_ip][low:high]
        if len(prior) < t.success_after_failures:
            continue
        alerts.append(
            Alert(
                rule="SUCCESS_AFTER_FAILURES",
                severity=Severity.CRITICAL,
                description=(
                    f"Successful login for '{login.user}' from {login.src_ip} "
                    f"after {len(prior)} failed attempts: possible compromised account"
                ),
                first_seen=prior[0].timestamp,
                last_seen=login.timestamp,
                count=len(prior),
                src_ip=login.src_ip,
                user=login.user,
                details={"failed_attempts": len(prior), "method": login.method},
                evidence=[e.raw for e in prior[-(MAX_EVIDENCE - 1):]] + [login.raw],
            )
        )
    return alerts


def _is_off_hours(hour: int, start: int, end: int) -> bool:
    if start > end:  # plage qui passe minuit : 22h -> 6h
        return hour >= start or hour < end
    return start <= hour < end


def detect_off_hours_login(events: list[Event], t: Thresholds) -> list[Alert]:
    """Connexion réussie à une heure inhabituelle (nuit). L'heure est celle du log, pas celle de l'utilisateur."""
    alerts = []
    for e in events:
        if e.type is EventType.SSH_ACCEPTED and _is_off_hours(
            e.timestamp.hour, t.off_hours_start, t.off_hours_end
        ):
            alerts.append(
                Alert(
                    rule="OFF_HOURS_LOGIN",
                    severity=Severity.MEDIUM,
                    description=f"Login for '{e.user}' from {e.src_ip} at {e.timestamp:%H:%M}",
                    first_seen=e.timestamp,
                    last_seen=e.timestamp,
                    count=1,
                    src_ip=e.src_ip,
                    user=e.user,
                    details={"method": e.method, "hour": e.timestamp.hour},
                    evidence=[e.raw],
                )
            )
    return alerts


def detect_privilege_escalation(events: list[Event], t: Thresholds) -> list[Alert]:
    """Échecs répétés de `sudo` / `su` pour un même compte : tentative d'élévation de privilèges."""
    failures = [e for e in events if e.type in (EventType.SUDO_AUTH_FAILURE, EventType.SU_AUTH_FAILURE)]
    alerts = []
    for user, user_events in _group_by(failures, lambda e: e.user).items():
        for burst in _bursts(user_events, t.privesc_window, lambda w: len(w) >= t.privesc_failures):
            count = len(burst)
            tools = sorted({"sudo" if e.type is EventType.SUDO_AUTH_FAILURE else "su" for e in burst})
            alerts.append(
                Alert(
                    rule="PRIVILEGE_ESCALATION_ATTEMPT",
                    severity=Severity.HIGH if count >= t.privesc_high else Severity.MEDIUM,
                    description=f"{count} failed {'/'.join(tools)} authentications for '{user}'",
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=count,
                    user=user,
                    details={"tools": tools, "host": burst[0].host},
                    evidence=_evidence(burst),
                )
            )
    return alerts


def detect_port_scan(events: list[Event], t: Thresholds) -> list[Alert]:
    """Une même IP sonde de nombreux ports distincts (reconnaissance de type nmap).

    On compte les ports DISTINCTS : 15 essais sur le seul port 23 sont un robot
    qui insiste (bruit), pas un scan. Analogie : essayer les portes de tout
    l'immeuble, pas sonner 15 fois à la même.
    """
    blocks = [e for e in events if e.type is EventType.FIREWALL_BLOCK and e.dst_port is not None]
    alerts = []
    for ip, ip_events in _group_by(blocks, lambda e: e.src_ip).items():
        hit = lambda w: len({e.dst_port for e in w}) >= t.portscan_ports  # noqa: E731
        for burst in _bursts(ip_events, t.portscan_window, hit):
            ports = sorted({e.dst_port for e in burst})
            targets = sorted({e.dst_ip for e in burst if e.dst_ip})
            alerts.append(
                Alert(
                    rule="PORT_SCAN",
                    severity=Severity.HIGH if len(ports) >= t.portscan_high else Severity.MEDIUM,
                    description=f"{len(ports)} distinct ports probed from {ip}",
                    first_seen=burst[0].timestamp,
                    last_seen=burst[-1].timestamp,
                    count=len(ports),
                    src_ip=ip,
                    details={"distinct_ports": len(ports), "sample_ports": ports[:10], "targets": targets[:5]},
                    evidence=_evidence(burst),
                )
            )
    return alerts


def analyze(events: Iterable[Event], thresholds: Thresholds | None = None) -> list[Alert]:
    """Applique toutes les règles ; alertes triées de la plus grave à la moins grave."""
    t = thresholds or Thresholds()
    ordered = sorted(events, key=lambda e: e.timestamp)
    alerts = [
        *detect_ssh_brute_force(ordered, t),
        *detect_user_enumeration(ordered, t),
        *detect_success_after_failures(ordered, t),
        *detect_off_hours_login(ordered, t),
        *detect_privilege_escalation(ordered, t),
        *detect_port_scan(ordered, t),
    ]
    alerts.sort(key=lambda a: (-int(a.severity), a.first_seen))
    return alerts
