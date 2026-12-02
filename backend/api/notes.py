from typing import Optional
from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend.database import get_db
from backend.models import AnalystNote

router = APIRouter(prefix="/api/notes", tags=["notes"])


class NoteIn(BaseModel):
    target_type: str  # packet, session
    target_id: int
    note: str = ""
    bookmarked: bool = False


@router.get("")
def list_notes(
    target_type: Optional[str] = None,
    target_id: Optional[int] = None,
    bookmarked_only: bool = Query(default=False),
    db: DbSession = Depends(get_db),
):
    query = db.query(AnalystNote)
    if target_type:
        query = query.filter(AnalystNote.target_type == target_type)
    if target_id is not None:
        query = query.filter(AnalystNote.target_id == target_id)
    if bookmarked_only:
        query = query.filter(AnalystNote.bookmarked.is_(True))
    rows = query.order_by(AnalystNote.created_at.desc()).all()
    return [
        {
            "id": r.id,
            "target_type": r.target_type,
            "target_id": r.target_id,
            "note": r.note,
            "bookmarked": r.bookmarked,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]


@router.post("", status_code=201)
def upsert_note(item: NoteIn, db: DbSession = Depends(get_db)):
    if item.target_type not in ("packet", "session"):
        raise HTTPException(status_code=400, detail="target_type must be packet or session")
    existing = (
        db.query(AnalystNote)
        .filter(AnalystNote.target_type == item.target_type, AnalystNote.target_id == item.target_id)
        .first()
    )
    if existing:
        existing.note = item.note
        existing.bookmarked = item.bookmarked
        db.commit()
        db.refresh(existing)
        row = existing
    else:
        row = AnalystNote(
            target_type=item.target_type,
            target_id=item.target_id,
            note=item.note,
            bookmarked=item.bookmarked,
        )
        db.add(row)
        db.commit()
        db.refresh(row)
    return {
        "id": row.id,
        "target_type": row.target_type,
        "target_id": row.target_id,
        "note": row.note,
        "bookmarked": row.bookmarked,
    }
