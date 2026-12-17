import asyncio
import logging
import time
from uuid import UUID

import httpx

from config import get_settings

logger = logging.getLogger("vaultguard.mailer")


class AlertMailer:
    """Sends breach alert emails via Resend API with per-(user_id, ip) cooldown."""

    def __init__(self) -> None:
        self._last_sent: dict[tuple[UUID, str], float] = {}
        self._lock = asyncio.Lock()

    async def _should_send(self, user_id: UUID, intruder_ip: str) -> bool:
        settings = get_settings()
        now = time.monotonic()
        key = (user_id, intruder_ip)
        async with self._lock:
            last = self._last_sent.get(key)
            if last is not None and (now - last) < settings.ALERT_COOLDOWN_SECONDS:
                return False
            self._last_sent[key] = now
            return True

    async def send_breach_alert(
        self,
        user_id: UUID,
        recipient_email: str,
        intruder_ip: str,
        threat_score: int,
        compromised_rooms: list[str],
    ) -> None:
        """Send an email alert if cooldown has elapsed, or log gracefully if unset."""
        if not await self._should_send(user_id, intruder_ip):
            logger.info(
                "Skipping breach email for user=%s ip=%s due to cooldown.",
                user_id,
                intruder_ip,
            )
            return

        settings = get_settings()
        rooms_str = ", ".join(compromised_rooms) if compromised_rooms else "unknown"
        subject = f"[VaultGuard ALERT] Threat Score {threat_score}/100 - IP {intruder_ip}"
        html_body = (
            "<h2>VaultGuard Security Breach Alert</h2>"
            f"<p><strong>Intruder IP:</strong> {intruder_ip}</p>"
            f"<p><strong>Threat Score:</strong> {threat_score}/100</p>"
            f"<p><strong>Compromised Rooms:</strong> {rooms_str}</p>"
            "<p>Log into your VaultGuard dashboard to inspect the live timeline.</p>"
        )

        if not settings.RESEND_API_KEY:
            logger.warning(
                "RESEND_API_KEY not configured; alert logged instead of emailed. "
                "user=%s to=%s ip=%s score=%d rooms=%s",
                user_id,
                recipient_email,
                intruder_ip,
                threat_score,
                rooms_str,
            )
            return

        try:
            async with httpx.AsyncClient(timeout=10.0) as client:
                response = await client.post(
                    "https://api.resend.com/emails",
                    headers={
                        "Authorization": f"Bearer {settings.RESEND_API_KEY}",
                        "Content-Type": "application/json",
                    },
                    json={
                        "from": settings.FROM_EMAIL,
                        "to": [recipient_email],
                        "subject": subject,
                        "html": html_body,
                    },
                )
                if response.status_code >= 400:
                    logger.error(
                        "Resend API error status=%d body=%s",
                        response.status_code,
                        response.text,
                    )
                else:
                    logger.info(
                        "Breach alert email sent to %s for IP %s",
                        recipient_email,
                        intruder_ip,
                    )
        except httpx.HTTPError as exc:
            logger.error("Failed to send breach alert email: %s", exc)


alert_mailer = AlertMailer()
