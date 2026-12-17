import asyncio
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from typing import Any
from uuid import UUID

from masking import mask_log_event
from schemas import LogEvent

BRUTE_FORCE_WINDOW_SECONDS = 60
LATERAL_WINDOW_SECONDS = 120
BRUTE_FORCE_THRESHOLD = 10
LATERAL_ROOM_THRESHOLD = 3
LARGE_EXFIL_BYTES = 10_000_000

_FAILED_STATUSES = {"failed", "fail", "401", "403", "denied", "error", "unauthorized"}
_SUCCESS_STATUSES = {"success", "ok", "200", "201", "allowed", "authenticated"}
_AUTH_ACTION_KEYWORDS = ("login", "auth", "signin", "sign_in", "token")


def _extract_room(resource: str) -> str:
    """Derive a logical vault room name from a resource path."""
    path = resource.split("?", 1)[0].strip("/")
    if not path:
        return "general"
    segments = [seg for seg in path.split("/") if seg]
    if not segments:
        return "general"
    if segments[0].lower() in {"vault", "api", "v1", "v2"} and len(segments) > 1:
        if segments[1].lower() in {"v1", "v2"} and len(segments) > 2:
            return segments[2].lower()
        return segments[1].lower()
    return segments[0].lower()


def _is_auth_action(action: str) -> bool:
    lowered = action.lower()
    return any(kw in lowered for kw in _AUTH_ACTION_KEYWORDS)


def _normalize_ts(ts: datetime) -> datetime:
    if ts.tzinfo is None:
        return ts.replace(tzinfo=timezone.utc)
    return ts.astimezone(timezone.utc)


@dataclass
class _UserDetectorState:
    failed_logins_by_ip: dict[str, deque[datetime]] = field(
        default_factory=lambda: defaultdict(deque)
    )
    breached_ips: dict[str, datetime] = field(default_factory=dict)
    rooms_by_ip: dict[str, deque[tuple[datetime, str]]] = field(
        default_factory=lambda: defaultdict(deque)
    )
    rooms_by_session: dict[str, deque[tuple[datetime, str]]] = field(
        default_factory=lambda: defaultdict(deque)
    )
    room_status: dict[str, str] = field(default_factory=dict)
    recent_alerts: deque[dict[str, Any]] = field(default_factory=deque)
    lock: asyncio.Lock = field(default_factory=asyncio.Lock)


class LiveDetector:
    """Per-user sliding-window threat detector for live log streams."""

    def __init__(self) -> None:
        self._states: dict[UUID, _UserDetectorState] = {}
        self._states_lock = asyncio.Lock()

    async def _get_state(self, user_id: UUID) -> _UserDetectorState:
        async with self._states_lock:
            state = self._states.get(user_id)
            if state is None:
                state = _UserDetectorState()
                self._states[user_id] = state
            return state

    @staticmethod
    def _upgrade_room_status(
        room_status: dict[str, str], room: str, target: str
    ) -> None:
        rank = {"safe": 0, "suspicious": 1, "compromised": 2}
        current = room_status.get(room, "safe")
        if rank.get(target, 0) > rank.get(current, 0):
            room_status[room] = target

    @staticmethod
    def _prune_deque(dq: deque[datetime], cutoff: datetime) -> None:
        while dq and dq[0] < cutoff:
            dq.popleft()

    @staticmethod
    def _prune_room_deque(dq: deque[tuple[datetime, str]], cutoff: datetime) -> None:
        while dq and dq[0][0] < cutoff:
            dq.popleft()

    async def process_batch(
        self, user_id: UUID, events: list[LogEvent]
    ) -> dict[str, Any]:
        """Mask PII and evaluate brute-force, lateral movement, and threat score."""
        state = await self._get_state(user_id)
        async with state.lock:
            masked_events: list[dict[str, Any]] = []
            new_alerts: list[dict[str, Any]] = []
            breach_ips_to_notify: set[str] = set()

            sorted_events = sorted(events, key=lambda e: _normalize_ts(e.timestamp))
            latest_ts = (
                _normalize_ts(sorted_events[-1].timestamp)
                if sorted_events
                else datetime.now(timezone.utc)
            )

            for event in sorted_events:
                masked = mask_log_event(event)
                masked_events.append(masked)

                ts = _normalize_ts(event.timestamp)
                ip = event.ip
                status_lower = event.status.strip().lower()
                room = _extract_room(event.resource)
                state.room_status.setdefault(room, "safe")

                bf_cutoff = ts - timedelta(seconds=BRUTE_FORCE_WINDOW_SECONDS)
                lat_cutoff = ts - timedelta(seconds=LATERAL_WINDOW_SECONDS)

                # 1. Brute-force detection (10+ failed logins in 60s followed by success -> BREACH)
                if _is_auth_action(event.action):
                    ip_failures = state.failed_logins_by_ip[ip]
                    self._prune_deque(ip_failures, bf_cutoff)

                    if status_lower in _FAILED_STATUSES:
                        ip_failures.append(ts)
                        if len(ip_failures) >= BRUTE_FORCE_THRESHOLD:
                            self._upgrade_room_status(
                                state.room_status, room, "suspicious"
                            )
                            alert = {
                                "type": "brute_force_attempt",
                                "severity": "high",
                                "ip": ip,
                                "room": room,
                                "count": len(ip_failures),
                                "timestamp": ts.isoformat(),
                                "message": (
                                    f"Brute-force activity from {ip} "
                                    f"({len(ip_failures)} failed logins in 60s)"
                                ),
                            }
                            new_alerts.append(alert)
                            state.recent_alerts.append(alert)

                    elif status_lower in _SUCCESS_STATUSES:
                        if len(ip_failures) >= BRUTE_FORCE_THRESHOLD:
                            state.breached_ips[ip] = ts
                            self._upgrade_room_status(
                                state.room_status, room, "compromised"
                            )
                            breach_ips_to_notify.add(ip)
                            alert = {
                                "type": "BREACH",
                                "severity": "critical",
                                "ip": ip,
                                "room": room,
                                "count": len(ip_failures),
                                "timestamp": ts.isoformat(),
                                "message": (
                                    f"BREACH: {ip} succeeded after "
                                    f"{len(ip_failures)} failed logins in 60s"
                                ),
                            }
                            new_alerts.append(alert)
                            state.recent_alerts.append(alert)
                            ip_failures.clear()

                # 2. Lateral movement detection (3+ vault rooms in 2 minutes by IP or session)
                ip_rooms = state.rooms_by_ip[ip]
                self._prune_room_deque(ip_rooms, lat_cutoff)
                ip_rooms.append((ts, room))
                distinct_ip_rooms = {r for _, r in ip_rooms}

                sess_rooms = state.rooms_by_session[event.session_id]
                self._prune_room_deque(sess_rooms, lat_cutoff)
                sess_rooms.append((ts, room))
                distinct_sess_rooms = {r for _, r in sess_rooms}

                if (
                    len(distinct_ip_rooms) >= LATERAL_ROOM_THRESHOLD
                    or len(distinct_sess_rooms) >= LATERAL_ROOM_THRESHOLD
                ):
                    is_breached_ip = ip in state.breached_ips and (
                        ts - state.breached_ips[ip]
                    ) <= timedelta(minutes=10)
                    target_status = "compromised" if is_breached_ip else "suspicious"
                    touched = distinct_ip_rooms | distinct_sess_rooms
                    for r in touched:
                        self._upgrade_room_status(state.room_status, r, target_status)
                    if is_breached_ip:
                        breach_ips_to_notify.add(ip)

                    alert = {
                        "type": "lateral_movement",
                        "severity": "critical" if is_breached_ip else "high",
                        "ip": ip,
                        "session_id": event.session_id,
                        "rooms": sorted(touched),
                        "timestamp": ts.isoformat(),
                        "message": (
                            f"Lateral movement detected for IP {ip} / "
                            f"session {event.session_id} across {len(touched)} rooms"
                        ),
                    }
                    new_alerts.append(alert)
                    state.recent_alerts.append(alert)

                # 3. High bytes_out anomaly
                if event.bytes_out is not None and event.bytes_out >= LARGE_EXFIL_BYTES:
                    self._upgrade_room_status(state.room_status, room, "suspicious")
                    alert = {
                        "type": "data_exfiltration",
                        "severity": "high",
                        "ip": ip,
                        "room": room,
                        "bytes_out": event.bytes_out,
                        "timestamp": ts.isoformat(),
                        "message": (
                            f"Large outbound transfer ({event.bytes_out} bytes) "
                            f"from room {room} by {ip}"
                        ),
                    }
                    new_alerts.append(alert)
                    state.recent_alerts.append(alert)

            # Prune recent_alerts to last 120s relative to latest_ts
            alert_cutoff = latest_ts - timedelta(seconds=LATERAL_WINDOW_SECONDS)
            while state.recent_alerts:
                first_ts = datetime.fromisoformat(state.recent_alerts[0]["timestamp"])
                if first_ts < alert_cutoff:
                    state.recent_alerts.popleft()
                else:
                    break

            threat_score = self._calculate_threat_score(state)

            compromised_rooms = [
                r for r, s in state.room_status.items() if s == "compromised"
            ]
            should_email = bool(breach_ips_to_notify) or (
                bool(compromised_rooms) and threat_score >= 70
            )
            if should_email and not breach_ips_to_notify and sorted_events:
                breach_ips_to_notify.add(sorted_events[-1].ip)

            return {
                "events": masked_events,
                "alerts": new_alerts,
                "rooms": dict(state.room_status),
                "threat_score": threat_score,
                "breach_ips": sorted(breach_ips_to_notify) if should_email else [],
                "compromised_rooms": compromised_rooms,
            }

    @staticmethod
    def _calculate_threat_score(state: _UserDetectorState) -> int:
        score = 0
        for room_state in state.room_status.values():
            if room_state == "compromised":
                score += 35
            elif room_state == "suspicious":
                score += 15

        has_breach = any(a.get("type") == "BREACH" for a in state.recent_alerts)
        has_lateral = any(
            a.get("type") == "lateral_movement" for a in state.recent_alerts
        )
        has_bf = any(
            a.get("type") == "brute_force_attempt" for a in state.recent_alerts
        )
        has_exfil = any(
            a.get("type") == "data_exfiltration" for a in state.recent_alerts
        )

        if has_breach:
            score += 35
        if has_lateral:
            score += 20
        if has_bf:
            score += 15
        if has_exfil:
            score += 15

        return max(0, min(100, score))


live_detector = LiveDetector()
