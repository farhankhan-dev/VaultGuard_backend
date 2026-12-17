import json

from fastapi import APIRouter, BackgroundTasks, Depends, Header, HTTPException, Request, status
from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config import get_settings
from database import get_db
from live_detector import live_detector
from mailer import alert_mailer
from models import APIKey, User
from rate_limit import ingest_rate_limit_key, limiter
from routers.live import ws_manager
from schemas import IngestResponse, LogEvent
from security import hash_api_key

router = APIRouter(tags=["ingest"])

_LOG_EVENT_LIST_ADAPTER = TypeAdapter(list[LogEvent])


async def _authenticate_api_key(
    x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    db: AsyncSession = Depends(get_db),
) -> User:
    if not x_api_key:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing X-API-Key header.",
        )

    key_hash = hash_api_key(x_api_key)
    result = await db.execute(
        select(User)
        .join(APIKey, APIKey.user_id == User.id)
        .where(APIKey.key_hash == key_hash)
    )
    user = result.scalar_one_or_none()
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid API key.",
        )
    return user


@router.post("/ingest", response_model=IngestResponse)
@limiter.limit("60/minute", key_func=ingest_rate_limit_key)
async def ingest_logs(
    request: Request,
    background_tasks: BackgroundTasks,
    user: User = Depends(_authenticate_api_key),
) -> IngestResponse:
    """Ingest a batch of live log events, mask PII, run detector, and stream."""
    settings = get_settings()

    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            if int(content_length) > settings.MAX_INGEST_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail="Payload exceeds 2 MB limit.",
                )
        except ValueError:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header.",
            )

    raw_body = await request.body()
    if len(raw_body) > settings.MAX_INGEST_BYTES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail="Payload exceeds 2 MB limit.",
        )

    try:
        parsed_json = json.loads(raw_body)
    except json.JSONDecodeError:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request body must be valid JSON.",
        )

    if not isinstance(parsed_json, list):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON array of log events.",
        )

    if len(parsed_json) > settings.MAX_INGEST_EVENTS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Batch exceeds maximum of {settings.MAX_INGEST_EVENTS} events.",
        )

    try:
        events = _LOG_EVENT_LIST_ADAPTER.validate_python(parsed_json)
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=exc.errors(),
        )

    result = await live_detector.process_batch(user.id, events)

    ws_payload = {
        "type": "live_update",
        "events": result["events"],
        "alerts": result["alerts"],
        "rooms": result["rooms"],
        "threat_score": result["threat_score"],
    }
    await ws_manager.broadcast_to_user(user.id, ws_payload)

    for intruder_ip in result["breach_ips"]:
        background_tasks.add_task(
            alert_mailer.send_breach_alert,
            user.id,
            user.email,
            intruder_ip,
            result["threat_score"],
            result["compromised_rooms"],
        )

    return IngestResponse(
        accepted=len(events),
        threat_score=result["threat_score"],
        alerts_triggered=len(result["alerts"]),
        rooms=result["rooms"],
    )
