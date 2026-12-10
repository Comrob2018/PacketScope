import base64
import hashlib
import hmac
import json
import os
import time
from typing import Optional
from fastapi import APIRouter, Cookie, Depends, Header, HTTPException, Response
from pydantic import BaseModel
from sqlalchemy.orm import Session as DbSession

from backend import config as app_config
from backend.database import get_db
from backend.models import AuditLog, UserAccount

router = APIRouter(prefix="/api/auth", tags=["auth"])


def _hash_password(password: str, salt: bytes | None = None) -> str:
    salt = salt or os.urandom(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, 100_000)
    return f"{salt.hex()}:{dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt_hex, dk_hex = stored.split(":", 1)
        expected = _hash_password(password, bytes.fromhex(salt_hex))
        return hmac.compare_digest(expected, stored)
    except Exception:
        return False


def _sign_token(username: str, role: str) -> str:
    payload = json.dumps({"u": username, "r": role, "exp": int(time.time()) + 86400}).encode("utf-8")
    b64 = base64.urlsafe_b64encode(payload).decode("ascii")
    sig = hmac.new(app_config.AUTH_SECRET.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{b64}.{sig}"


def _verify_token(token: str) -> Optional[dict[str, str]]:
    try:
        b64, sig = token.split(".", 1)
        expected = hmac.new(app_config.AUTH_SECRET.encode("utf-8"), b64.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(sig, expected):
            return None
        data = json.loads(base64.urlsafe_b64decode(b64.encode("ascii")))
        if data.get("exp", 0) < time.time():
            return None
        return {"username": data["u"], "role": data["r"]}
    except Exception:
        return None


def log_audit(db: DbSession, username: str, action: str, resource: str = "", detail: str = "") -> None:
    try:
        db.add(AuditLog(username=username, action=action, resource=resource, detail=detail))
        db.commit()
    except Exception:
        db.rollback()


def get_current_user(
    ps_session: str | None = Cookie(default=None),
    authorization: str | None = Header(default=None),
) -> dict[str, str]:
    if not app_config.AUTH_ENABLED:
        return {"username": "local-admin", "role": "admin"}
    token = ps_session
    if not token and authorization and authorization.lower().startswith("bearer "):
        token = authorization.split(" ", 1)[1].strip()
    if not token:
        raise HTTPException(status_code=401, detail="Authentication required")
    user = _verify_token(token)
    if not user:
        raise HTTPException(status_code=401, detail="Invalid or expired session token")
    return user


def require_role(*roles: str):
    def _dep(user: dict[str, str] = Depends(get_current_user)) -> dict[str, str]:
        if app_config.AUTH_ENABLED and user["role"] not in roles:
            raise HTTPException(status_code=403, detail=f"Requires role: {', '.join(roles)}")
        return user
    return _dep


class LoginIn(BaseModel):
    username: str
    password: str


class UserCreateIn(BaseModel):
    username: str
    password: str
    role: str = "analyst"


@router.get("/status")
def auth_status(
    ps_session: str | None = Cookie(default=None),
    authorization: str | None = Header(default=None),
    db: DbSession = Depends(get_db),
):
    has_users = db.query(UserAccount).count() > 0
    current = None
    if not app_config.AUTH_ENABLED:
        current = {"username": "local-admin", "role": "admin"}
    else:
        token = ps_session or (authorization.split(" ", 1)[1].strip() if authorization and authorization.lower().startswith("bearer ") else None)
        if token:
            current = _verify_token(token)
    return {"auth_enabled": app_config.AUTH_ENABLED, "has_users": has_users, "user": current}


@router.post("/setup", status_code=201)
def setup_initial_admin(req: LoginIn, db: DbSession = Depends(get_db)):
    if db.query(UserAccount).count() > 0:
        raise HTTPException(status_code=409, detail="Users already exist")
    user = UserAccount(username=req.username.strip(), password_hash=_hash_password(req.password), role="admin")
    db.add(user)
    db.commit()
    log_audit(db, user.username, "setup_admin", f"user:{user.username}")
    return {"username": user.username, "role": user.role}


@router.post("/login")
def login(req: LoginIn, response: Response, db: DbSession = Depends(get_db)):
    user = db.query(UserAccount).filter(UserAccount.username == req.username.strip()).first()
    if not user or not _verify_password(req.password, user.password_hash):
        raise HTTPException(status_code=401, detail="Invalid username or password")
    token = _sign_token(user.username, user.role)
    response.set_cookie("ps_session", token, httponly=True, samesite="lax", max_age=86400)
    log_audit(db, user.username, "login", f"user:{user.username}")
    return {"username": user.username, "role": user.role, "token": token}


@router.post("/logout")
def logout(response: Response):
    response.delete_cookie("ps_session")
    return {"status": "ok"}


@router.get("/users")
def list_users(_u: dict = Depends(require_role("admin")), db: DbSession = Depends(get_db)):
    rows = db.query(UserAccount).order_by(UserAccount.id.asc()).all()
    return [{"id": r.id, "username": r.username, "role": r.role, "created_at": r.created_at.isoformat()} for r in rows]


@router.post("/users", status_code=201)
def create_user(req: UserCreateIn, admin: dict = Depends(require_role("admin")), db: DbSession = Depends(get_db)):
    if req.role not in ("admin", "analyst", "readonly"):
        raise HTTPException(status_code=400, detail="role must be admin, analyst, or readonly")
    if db.query(UserAccount).filter(UserAccount.username == req.username.strip()).first():
        raise HTTPException(status_code=409, detail="Username already exists")
    u = UserAccount(username=req.username.strip(), password_hash=_hash_password(req.password), role=req.role)
    db.add(u)
    db.commit()
    db.refresh(u)
    log_audit(db, admin["username"], "create_user", f"user:{u.username}", f"role={u.role}")
    return {"id": u.id, "username": u.username, "role": u.role}


@router.delete("/users/{user_id}", status_code=204)
def delete_user(user_id: int, admin: dict = Depends(require_role("admin")), db: DbSession = Depends(get_db)):
    u = db.query(UserAccount).filter(UserAccount.id == user_id).first()
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    uname = u.username
    db.delete(u)
    db.commit()
    log_audit(db, admin["username"], "delete_user", f"user:{uname}")
    return None


@router.get("/audit")
def list_audit_logs(limit: int = 100, db: DbSession = Depends(get_db), _u: dict = Depends(require_role("admin", "analyst"))):
    rows = db.query(AuditLog).order_by(AuditLog.created_at.desc(), AuditLog.id.desc()).limit(min(limit, 500)).all()
    return [
        {
            "id": r.id,
            "username": r.username,
            "action": r.action,
            "resource": r.resource,
            "detail": r.detail,
            "created_at": r.created_at.isoformat(),
        }
        for r in rows
    ]
