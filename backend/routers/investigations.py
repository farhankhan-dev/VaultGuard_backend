from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from database import get_db
from models import Investigation, User
from schemas import (
    InvestigationCreate,
    InvestigationDetail,
    InvestigationSummary,
)
from security import get_current_user

router = APIRouter(prefix="/investigations", tags=["investigations"])


@router.post(
    "",
    response_model=InvestigationDetail,
    status_code=status.HTTP_201_CREATED,
)
async def create_investigation(
    payload: InvestigationCreate,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> InvestigationDetail:
    """Save an investigation report for the authenticated user."""
    investigation = Investigation(
        user_id=current_user.id,
        title=payload.title.strip(),
        threat_score=payload.threat_score,
        intruders=payload.intruders,
        timeline=payload.timeline,
        rooms=payload.rooms,
    )
    db.add(investigation)
    await db.commit()
    await db.refresh(investigation)
    return InvestigationDetail.model_validate(investigation)


@router.get("", response_model=list[InvestigationSummary])
async def list_investigations(
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> list[InvestigationSummary]:
    """List saved investigations for the authenticated user, newest first."""
    result = await db.execute(
        select(Investigation)
        .where(Investigation.user_id == current_user.id)
        .order_by(Investigation.created_at.desc())
    )
    items = result.scalars().all()
    return [InvestigationSummary.model_validate(item) for item in items]


@router.get("/{investigation_id}", response_model=InvestigationDetail)
async def get_investigation(
    investigation_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> InvestigationDetail:
    """Fetch a full investigation report if owned by the authenticated user."""
    result = await db.execute(
        select(Investigation).where(Investigation.id == investigation_id)
    )
    investigation = result.scalar_one_or_none()
    if investigation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation not found.",
        )
    if investigation.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to access this investigation.",
        )
    return InvestigationDetail.model_validate(investigation)


@router.delete("/{investigation_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_investigation(
    investigation_id: UUID,
    current_user: User = Depends(get_current_user),
    db: AsyncSession = Depends(get_db),
) -> None:
    """Delete an investigation report if owned by the authenticated user."""
    result = await db.execute(
        select(Investigation).where(Investigation.id == investigation_id)
    )
    investigation = result.scalar_one_or_none()
    if investigation is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Investigation not found.",
        )
    if investigation.user_id != current_user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to delete this investigation.",
        )

    await db.delete(investigation)
    await db.commit()
