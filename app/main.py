import asyncio
import hashlib
import mimetypes
import os
import re
import secrets
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Dict, List, Optional, Union

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Query,
    Request,
    UploadFile,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import Response, StreamingResponse
from pydantic import BaseModel, Field
from sqlalchemy import func, or_
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, joinedload

from app.auth import (
    admin_only,
    current_user,
    find_user,
    hash_password,
    make_token,
    norm_phone,
    require_active_consent,
    user_id_from_token,
    verify_password,
)
from app.config import ALLOWED_EXTENSIONS, CORS_ORIGINS, MAX_UPLOAD_SIZE, UPLOAD_DIR
from app.crypto import encrypt_stream_to_file, iter_decrypted_range, plaintext_size
from app.database import SessionLocal, engine, ensure_schema, get_db
from app.models import (
    AuditLog,
    Call,
    ChatMessage,
    ChatThread,
    Consent,
    PasswordReset,
    Recording,
    SyncTelemetry,
    User,
    utcnow,
)

class _ChatConnectionManager:
    """Tracks active WebSocket connections per user for real-time 1-on-1 chat."""

    def __init__(self) -> None:
        self._connections: Dict[int, Dict[WebSocket, asyncio.AbstractEventLoop]] = {}
        self._loop: Optional[asyncio.AbstractEventLoop] = None

    def set_loop(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop

    async def connect(self, user_id: int, ws: WebSocket) -> None:
        await ws.accept()
        loop = asyncio.get_running_loop()
        self._loop = loop
        self._connections.setdefault(user_id, {})[ws] = loop

    def disconnect(self, user_id: int, ws: WebSocket) -> None:
        conns = self._connections.get(user_id)
        if not conns:
            return
        conns.pop(ws, None)
        if not conns:
            self._connections.pop(user_id, None)

    async def send_to_user(self, user_id: int, payload: dict) -> None:
        conns = list(self._connections.get(user_id, {}).items())
        if not conns:
            return
        current_loop = asyncio.get_running_loop()
        dead: List[WebSocket] = []
        for ws, ws_loop in conns:
            try:
                if ws_loop is current_loop:
                    await ws.send_json(payload)
                elif not ws_loop.is_closed():
                    asyncio.run_coroutine_threadsafe(ws.send_json(payload), ws_loop)
                else:
                    dead.append(ws)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.disconnect(user_id, ws)

    def notify_from_sync(self, user_id: int, payload: dict) -> None:
        conns = list(self._connections.get(user_id, {}).items())
        for ws, ws_loop in conns:
            if ws_loop.is_closed():
                self.disconnect(user_id, ws)
                continue
            try:
                asyncio.run_coroutine_threadsafe(ws.send_json(payload), ws_loop)
            except Exception:
                pass


chat_ws_manager = _ChatConnectionManager()


@asynccontextmanager
async def lifespan(_: FastAPI):
    ensure_schema()
    chat_ws_manager.set_loop(asyncio.get_running_loop())
    yield


app = FastAPI(title="DeviceHub CallVault API", version="2.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=CORS_ORIGINS,
    allow_credentials=False if CORS_ORIGINS == ["*"] else True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Range", "Accept-Ranges", "Content-Length", "Content-Type"],
)


# ---------------- Helpers ----------------
def parse_dt(value: Union[str, int, float, None]) -> datetime:
    if value is None:
        return utcnow()
    if isinstance(value, (int, float)):
        ts = value / 1000.0 if value > 1e12 else float(value)
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)
    raw = str(value).strip()
    if not raw:
        return utcnow()
    if raw.isdigit():
        num = int(raw)
        ts = num / 1000.0 if num > 1_000_000_000_000 else float(num)
        return datetime.fromtimestamp(ts, tz=timezone.utc).replace(tzinfo=None)
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid datetime format; use ISO 8601")
    return dt.astimezone(timezone.utc).replace(tzinfo=None) if dt.tzinfo else dt


def iso(dt: Optional[datetime]) -> Optional[str]:
    return dt.isoformat() + "Z" if dt else None


def normalize_call_type(val: Union[int, str, None]) -> int:
    if isinstance(val, int):
        if val in (0, 1, 2):
            return val
        raise HTTPException(status_code=422, detail="Call type must be 0, 1, or 2")
    s = str(val or "").strip().lower()
    mapping = {"0": 0, "incoming": 0, "1": 1, "outgoing": 1, "2": 2, "missed": 2}
    if s in mapping:
        return mapping[s]
    raise HTTPException(status_code=422, detail="Invalid call type")


def user_json(u: User) -> dict:
    return {
        "id": u.id,
        "name": u.name,
        "email": u.email,
        "phone": u.phone,
        "role": u.role,
        "created_at": iso(u.created_at),
    }


def ser_call(c: Call) -> dict:
    return {
        "id": c.id,
        "client_uuid": c.client_uuid,
        "user_id": c.user_id,
        "user_name": c.user.name if c.user else None,
        "name": c.name,
        "number": c.number,
        "phone_number": c.number,
        "type": c.type,
        "call_type": c.type,
        "call_status": c.call_status,
        "start_time": iso(c.start_time),
        "end_time": iso(c.end_time),
        "date": iso(c.date),
        "duration": c.duration,
        "has_recording": bool(c.has_recording),
        "created_at": iso(c.created_at),
    }


def ser_recording(r: Recording) -> dict:
    return {
        "id": r.id,
        "client_uuid": r.client_uuid,
        "user_id": r.user_id,
        "user_name": r.user.name if r.user else None,
        "call_id": r.call_id,
        "name": r.name,
        "number": r.call.number if r.call else "",
        "type": r.call.type if r.call else 0,
        "date": iso(r.date),
        "duration": r.duration,
        "has_recording": True,
        "size": r.size,
        "file_path": r.file_path,
        "file_url": f"/api/recordings/{r.id}/audio",
        "upload_status": r.upload_status,
        "consent_status": bool(r.consent_status),
        "encrypted": bool(r.encrypted),
        "created_at": iso(r.created_at),
    }


def write_audit(
    db: Session,
    admin_id: int,
    action: str,
    target_type: str,
    target_id: Optional[int] = None,
) -> None:
    db.add(
        AuditLog(
            admin_id=admin_id,
            action=action,
            target_type=target_type,
            target_id=target_id,
        )
    )
    db.commit()


_AUDIO_MIME_MAP = {
    ".m4a": "audio/mp4",
    ".mp4": "audio/mp4",
    ".mp3": "audio/mpeg",
    ".wav": "audio/wav",
    ".aac": "audio/aac",
    ".amr": "audio/amr",
    ".3gp": "audio/3gpp",
    ".ogg": "audio/ogg",
    ".opus": "audio/opus",
    ".flac": "audio/flac",
    ".webm": "audio/webm",
}


def resolve_audio_mime(ext: str, content_type: Optional[str] = None) -> str:
    ct = (content_type or "").split(";")[0].strip().lower()
    if ct and ct not in ("application/octet-stream", "binary/octet-stream"):
        return ct
    norm_ext = ext.lower() if ext.startswith(".") else f".{ext.lower()}"
    return _AUDIO_MIME_MAP.get(norm_ext) or mimetypes.guess_type(f"rec{norm_ext}")[0] or "audio/mp4"


def resolve_recording_file(file_path: str) -> Path:
    p = Path(file_path)
    if not p.is_absolute():
        p = UPLOAD_DIR / p
    return p


def _has_active_consent(db: Session, user_id: int) -> bool:
    c = db.query(Consent).filter(Consent.user_id == user_id).first()
    return bool(c and c.granted and c.revoked_at is None)


# ---------------- Health ----------------
@app.get("/health")
def health():
    return {"status": "ok"}


# ---------------- Auth Endpoints ----------------
class RegisterIn(BaseModel):
    name: str
    password: str
    email: Optional[str] = None
    phone: Optional[str] = None


class ForgotIn(BaseModel):
    identifier: str


class ResetIn(BaseModel):
    token: str
    new_password: str


@app.post("/api/auth/register")
def register(data: RegisterIn, db: Session = Depends(get_db)):
    if not (data.email or data.phone):
        raise HTTPException(status_code=422, detail="Provide email or phone")
    if len(data.password) < 4:
        raise HTTPException(status_code=422, detail="Password must be at least 4 characters")

    email = data.email.strip().lower() if data.email and data.email.strip() else None
    phone = norm_phone(data.phone) if data.phone and data.phone.strip() else None
    if not email and not phone:
        raise HTTPException(status_code=422, detail="Provide valid email or phone")

    if (email and db.query(User).filter(User.email == email).first()) or (
        phone and db.query(User).filter(User.phone == phone).first()
    ):
        raise HTTPException(status_code=400, detail="Account already exists")

    u = User(
        name=data.name.strip() or "User",
        email=email,
        phone=phone,
        password=hash_password(data.password),
        role="user",
    )
    db.add(u)
    db.commit()
    db.refresh(u)
    return {"token": make_token(u), "role": u.role, "user": user_json(u)}


@app.post("/api/auth/login")
async def login(request: Request, db: Session = Depends(get_db)):
    content_type = (request.headers.get("content-type") or "").lower()
    identifier = ""
    password = ""
    if "application/json" in content_type:
        body = await request.json()
        identifier = str(body.get("identifier") or body.get("username") or body.get("email") or "")
        password = str(body.get("password") or "")
    else:
        form = await request.form()
        identifier = str(form.get("identifier") or form.get("username") or form.get("email") or "")
        password = str(form.get("password") or "")

    if not identifier.strip() or not password:
        raise HTTPException(status_code=422, detail="Identifier and password are required")

    u = find_user(db, identifier)
    if not u or not verify_password(password, u.password):
        raise HTTPException(status_code=401, detail="Wrong phone/email or password")

    return {"token": make_token(u), "role": u.role, "user": user_json(u)}


@app.get("/api/auth/me")
def me(user: User = Depends(current_user), db: Session = Depends(get_db)):
    consent = db.query(Consent).filter(Consent.user_id == user.id).first()
    data = user_json(user)
    data["consent"] = {
        "granted": bool(consent and consent.granted and consent.revoked_at is None),
        "recording_enabled": bool(consent and consent.granted and consent.recording_enabled and consent.revoked_at is None),
        "granted_at": iso(consent.granted_at) if consent else None,
        "revoked_at": iso(consent.revoked_at) if consent else None,
    }
    return data


@app.post("/api/auth/forgot")
def forgot_password(data: ForgotIn, db: Session = Depends(get_db)):
    u = find_user(db, data.identifier)
    if u:
        raw = secrets.token_urlsafe(24)
        db.add(
            PasswordReset(
                user_id=u.id,
                expires_at=utcnow() + timedelta(minutes=30),
                token_hash=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            )
        )
        db.commit()
    return {"ok": True, "message": "If the account exists, a reset link has been sent."}


@app.post("/api/auth/reset")
def reset_password(data: ResetIn, db: Session = Depends(get_db)):
    h = hashlib.sha256(data.token.encode("utf-8")).hexdigest()
    pr = db.query(PasswordReset).filter(PasswordReset.token_hash == h, PasswordReset.used.is_(False)).first()
    if not pr or pr.expires_at < utcnow():
        raise HTTPException(status_code=400, detail="Invalid or expired token")
    if len(data.new_password) < 4:
        raise HTTPException(status_code=422, detail="Password must be at least 4 characters")
    u = db.get(User, pr.user_id)
    if not u:
        raise HTTPException(status_code=404, detail="User not found")
    u.password = hash_password(data.new_password)
    pr.used = True
    db.commit()
    return {"ok": True}


# ---------------- Consent & Data Withdrawal ----------------
class ConsentIn(BaseModel):
    granted: bool
    recording_enabled: Optional[bool] = None
    timestamp: Optional[str] = None


@app.get("/api/consent")
def get_consent(user: User = Depends(current_user), db: Session = Depends(get_db)):
    c = db.query(Consent).filter(Consent.user_id == user.id).first()
    if not c:
        return {
            "granted": False,
            "recording_enabled": False,
            "granted_at": None,
            "revoked_at": None,
        }
    active = bool(c.granted and c.revoked_at is None)
    return {
        "granted": active,
        "recording_enabled": bool(active and c.recording_enabled),
        "granted_at": iso(c.granted_at),
        "revoked_at": iso(c.revoked_at),
    }


@app.post("/api/consent")
def set_consent(data: ConsentIn, user: User = Depends(current_user), db: Session = Depends(get_db)):
    ts = parse_dt(data.timestamp) if data.timestamp else utcnow()
    c = db.query(Consent).filter(Consent.user_id == user.id).first()
    if not c:
        c = Consent(user_id=user.id)
        db.add(c)
    if data.granted:
        c.granted = True
        c.granted_at = c.granted_at or ts
        c.revoked_at = None
        if data.recording_enabled is not None:
            c.recording_enabled = bool(data.recording_enabled)
    else:
        c.granted = False
        c.recording_enabled = False
        c.revoked_at = ts
    db.commit()
    db.refresh(c)
    return {
        "ok": True,
        "granted": c.granted,
        "recording_enabled": bool(c.granted and c.recording_enabled),
        "granted_at": iso(c.granted_at),
        "revoked_at": iso(c.revoked_at),
    }


@app.delete("/api/me/data")
def delete_my_data(user: User = Depends(current_user), db: Session = Depends(get_db)):
    recs = db.query(Recording).filter(Recording.user_id == user.id).all()
    for r in recs:
        try:
            resolve_recording_file(r.file_path).unlink(missing_ok=True)
        except OSError:
            pass

    deleted_recordings = db.query(Recording).filter(Recording.user_id == user.id).delete(synchronize_session=False)
    deleted_calls = db.query(Call).filter(Call.user_id == user.id).delete(synchronize_session=False)
    db.query(SyncTelemetry).filter(SyncTelemetry.user_id == user.id).delete(synchronize_session=False)

    consent = db.query(Consent).filter(Consent.user_id == user.id).first()
    now = utcnow()
    if consent:
        consent.granted = False
        consent.recording_enabled = False
        consent.revoked_at = now
    else:
        db.add(Consent(user_id=user.id, granted=False, recording_enabled=False, revoked_at=now))

    db.commit()
    return {
        "ok": True,
        "deleted_calls": deleted_calls,
        "deleted_recordings": deleted_recordings,
    }


# ---------------- Calls ----------------
class CallIn(BaseModel):
    client_uuid: str
    name: str = "Unknown"
    number: Optional[str] = None
    phone_number: Optional[str] = None
    type: Union[int, str, None] = None
    call_type: Union[int, str, None] = None
    call_status: str = "completed"
    start_time: Union[str, int, None] = None
    end_time: Union[str, int, None] = None
    date: Union[str, int, None] = None
    duration: int = 0
    has_recording: bool = False


class CallsBulkIn(BaseModel):
    calls: List[CallIn] = Field(default_factory=list)


def _build_call_row(item: CallIn, user_id: int) -> dict:
    raw_type = item.type if item.type is not None else (item.call_type if item.call_type is not None else 0)
    raw_number = item.number if item.number is not None else (item.phone_number or "")
    start_dt = parse_dt(item.start_time) if item.start_time is not None else None
    end_dt = parse_dt(item.end_time) if item.end_time is not None else None
    call_dt = parse_dt(item.date) if item.date is not None else (start_dt or utcnow())
    return {
        "client_uuid": item.client_uuid.strip(),
        "user_id": user_id,
        "name": (item.name or "Unknown").strip() or "Unknown",
        "number": raw_number.strip(),
        "type": normalize_call_type(raw_type),
        "call_status": (item.call_status or "completed").strip().lower(),
        "start_time": start_dt or call_dt,
        "end_time": end_dt,
        "date": call_dt,
        "duration": max(0, int(item.duration)),
        "has_recording": bool(item.has_recording),
        "created_at": utcnow(),
    }


@app.post("/api/calls/bulk")
def bulk_upload_calls(
    data: CallsBulkIn,
    user: User = Depends(require_active_consent),
    db: Session = Depends(get_db),
):
    if not data.calls:
        return {"accepted": []}

    rows = []
    accepted: List[str] = []
    for item in data.calls:
        c_uuid = item.client_uuid.strip()
        if not c_uuid:
            continue
        rows.append(_build_call_row(item, user.id))
        accepted.append(c_uuid)

    if rows:
        dialect = engine.dialect.name
        if dialect == "postgresql":
            stmt = pg_insert(Call).values(rows).on_conflict_do_nothing(index_elements=["client_uuid"])
            db.execute(stmt)
        elif dialect == "sqlite":
            stmt = sqlite_insert(Call).values(rows).on_conflict_do_nothing(index_elements=["client_uuid"])
            db.execute(stmt)
        else:
            for row in rows:
                exists = db.query(Call.id).filter(Call.client_uuid == row["client_uuid"]).first()
                if not exists:
                    db.add(Call(**row))
        db.commit()

    return {"accepted": accepted}


@app.post("/api/calls")
def upsert_single_call(
    item: CallIn,
    user: User = Depends(require_active_consent),
    db: Session = Depends(get_db),
):
    c_uuid = item.client_uuid.strip()
    if not c_uuid:
        raise HTTPException(status_code=422, detail="client_uuid is required")
    existing = db.query(Call).filter(Call.client_uuid == c_uuid).first()
    if existing:
        if existing.user_id != user.id:
            raise HTTPException(status_code=409, detail="Call UUID conflict")
        row = _build_call_row(item, user.id)
        existing.call_status = row["call_status"]
        existing.end_time = row["end_time"] or existing.end_time
        existing.duration = max(existing.duration, row["duration"])
        existing.has_recording = existing.has_recording or row["has_recording"]
        db.commit()
        db.refresh(existing)
        return ser_call(existing)

    call = Call(**_build_call_row(item, user.id))
    db.add(call)
    db.commit()
    db.refresh(call)
    return ser_call(call)


@app.get("/api/calls")
def list_my_calls(
    search: str = "",
    call_type: Optional[str] = Query(None, alias="type"),
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    qs = db.query(Call).filter(Call.user_id == user.id)
    if call_type is not None and call_type != "":
        qs = qs.filter(Call.type == normalize_call_type(call_type))
    if search.strip():
        like = f"%{search.strip()}%"
        qs = qs.filter(or_(Call.name.ilike(like), Call.number.ilike(like)))
    items = qs.order_by(Call.date.desc()).offset(skip).limit(limit).all()
    return [ser_call(c) for c in items]


# ---------------- Recordings ----------------
@app.post("/api/recordings")
def upload_recording(
    client_uuid: str = Form(...),
    call_uuid: Optional[str] = Form(None),
    call_id: Optional[int] = Form(None),
    name: str = Form("Recording"),
    date: str = Form(...),
    duration: int = Form(0),
    file: UploadFile = File(...),
    user: User = Depends(require_active_consent),
    db: Session = Depends(get_db),
):
    c_uuid = client_uuid.strip()
    if not c_uuid:
        raise HTTPException(status_code=422, detail="client_uuid is required")

    existing = db.query(Recording).filter(Recording.client_uuid == c_uuid).first()
    if existing:
        if existing.user_id != user.id:
            raise HTTPException(status_code=409, detail="Recording UUID conflict")
        return {
            "ok": True,
            "id": existing.id,
            "client_uuid": existing.client_uuid,
            "call_id": existing.call_id,
            "file_url": f"/api/recordings/{existing.id}/audio",
            "upload_status": existing.upload_status,
            "consent_status": bool(existing.consent_status),
            "duplicate": True,
        }

    ext = os.path.splitext(file.filename or "")[1].lower() or ".m4a"
    if ext not in ALLOWED_EXTENSIONS:
        raise HTTPException(status_code=415, detail=f"Unsupported audio format: {ext}")

    user_dir = UPLOAD_DIR / str(user.id)
    user_dir.mkdir(parents=True, exist_ok=True)
    stored_rel = f"{user.id}/{uuid.uuid4().hex}{ext}.enc"
    dest = UPLOAD_DIR / stored_rel

    # Encrypt audio payload on disk with AES-256-CTR while preserving byte length
    size = encrypt_stream_to_file(file.file, dest, MAX_UPLOAD_SIZE)

    when = parse_dt(date)
    linked_call: Optional[Call] = None
    if call_uuid and call_uuid.strip():
        linked_call = (
            db.query(Call)
            .filter(Call.client_uuid == call_uuid.strip(), Call.user_id == user.id)
            .first()
        )
    elif call_id is not None:
        linked_call = (
            db.query(Call)
            .filter(Call.id == call_id, Call.user_id == user.id)
            .first()
        )

    rec = Recording(
        client_uuid=c_uuid,
        user_id=user.id,
        call_id=linked_call.id if linked_call else None,
        name=(name or "Recording").strip() or "Recording",
        date=when,
        duration=max(0, int(duration)),
        file_path=stored_rel,
        size=size,
        mime_type=resolve_audio_mime(ext, file.content_type),
        upload_status="synced",
        consent_status=True,
        encrypted=True,
    )
    if linked_call:
        linked_call.has_recording = True

    try:
        db.add(rec)
        db.commit()
        db.refresh(rec)
    except IntegrityError:
        db.rollback()
        dest.unlink(missing_ok=True)
        existing = db.query(Recording).filter(Recording.client_uuid == c_uuid).first()
        if existing and existing.user_id == user.id:
            return {
                "ok": True,
                "id": existing.id,
                "client_uuid": existing.client_uuid,
                "call_id": existing.call_id,
                "file_url": f"/api/recordings/{existing.id}/audio",
                "upload_status": existing.upload_status,
                "consent_status": bool(existing.consent_status),
                "duplicate": True,
            }
        raise HTTPException(status_code=409, detail="Duplicate recording UUID")

    return {
        "ok": True,
        "id": rec.id,
        "client_uuid": rec.client_uuid,
        "call_id": rec.call_id,
        "file_url": f"/api/recordings/{rec.id}/audio",
        "upload_status": rec.upload_status,
        "consent_status": bool(rec.consent_status),
    }


@app.get("/api/recordings")
def list_my_recordings(
    search: str = "",
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    qs = (
        db.query(Recording)
        .options(joinedload(Recording.call), joinedload(Recording.user))
        .filter(Recording.user_id == user.id)
    )
    if search.strip():
        like = f"%{search.strip()}%"
        qs = qs.filter(Recording.name.ilike(like))
    items = qs.order_by(Recording.date.desc()).offset(skip).limit(limit).all()
    return [ser_recording(r) for r in items]


@app.get("/api/recordings/sync-status")
def get_recording_sync_status(
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    total_recordings = (
        db.query(func.count(Recording.id))
        .filter(Recording.user_id == user.id)
        .scalar()
        or 0
    )
    synced_recordings = (
        db.query(func.count(Recording.id))
        .filter(Recording.user_id == user.id, Recording.upload_status == "synced")
        .scalar()
        or 0
    )
    telemetry = db.query(SyncTelemetry).filter(SyncTelemetry.user_id == user.id).first()
    return {
        "user_id": user.id,
        "consent_granted": _has_active_consent(db, user.id),
        "total_recordings": total_recordings,
        "synced_recordings": synced_recordings,
        "pending_uploads": telemetry.pending_uploads if telemetry else 0,
        "failed_uploads": telemetry.failed_uploads if telemetry else 0,
        "last_error": telemetry.last_error if telemetry else None,
        "last_sync_at": iso(telemetry.last_sync_at) if telemetry else None,
    }


class TelemetryIn(BaseModel):
    pending_uploads: int = 0
    failed_uploads: int = 0
    last_error: Optional[str] = None


@app.post("/api/sync/telemetry")
def update_sync_telemetry(
    data: TelemetryIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    t = db.query(SyncTelemetry).filter(SyncTelemetry.user_id == user.id).first()
    if not t:
        t = SyncTelemetry(user_id=user.id)
        db.add(t)
    t.pending_uploads = max(0, int(data.pending_uploads))
    t.failed_uploads = max(0, int(data.failed_uploads))
    t.last_error = data.last_error[:500] if data.last_error else None
    t.last_sync_at = utcnow()
    t.updated_at = utcnow()
    db.commit()
    return {"ok": True}


@app.post("/api/recordings/{rec_id}/retry")
def retry_recording_upload(
    rec_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    rec = _own_or_admin_recording(db, rec_id, user)
    full_path = resolve_recording_file(rec.file_path)
    if full_path.is_file():
        rec.upload_status = "synced"
        db.commit()
    return ser_recording(rec)


def _own_or_admin_recording(db: Session, rec_id: int, user: User) -> Recording:
    rec = (
        db.query(Recording)
        .options(joinedload(Recording.call), joinedload(Recording.user))
        .filter(Recording.id == rec_id)
        .first()
    )
    if not rec or (rec.user_id != user.id and user.role != "admin"):
        raise HTTPException(status_code=404, detail="Recording not found")
    return rec


@app.get("/api/recordings/{rec_id}/audio")
def stream_recording_audio(
    rec_id: int,
    range_header: Optional[str] = Header(None, alias="Range"),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    rec = _own_or_admin_recording(db, rec_id, user)
    if user.role == "admin":
        if not rec.consent_status or not _has_active_consent(db, rec.user_id):
            raise HTTPException(
                status_code=403,
                detail="User consent is required to access this recording.",
            )

    full_path = resolve_recording_file(rec.file_path)
    if not full_path.is_file():
        raise HTTPException(status_code=404, detail="Audio file missing from storage")

    if user.role == "admin":
        write_audit(db, user.id, "playback_recording", "recording", rec.id)

    file_size = rec.size if rec.size and rec.size > 0 else plaintext_size(full_path)
    ext_suffix = full_path.name.removesuffix(".enc")
    ext = os.path.splitext(ext_suffix)[1] or ".m4a"
    media_type = resolve_audio_mime(ext, rec.mime_type)
    safe_filename = re.sub(r"[^A-Za-z0-9._-]+", "_", rec.name or "recording")

    base_headers = {
        "Accept-Ranges": "bytes",
        "Content-Disposition": f'inline; filename="{safe_filename}{ext}"',
    }

    if range_header:
        match = re.match(r"bytes=(\d*)-(\d*)", range_header.strip())
        if not match:
            raise HTTPException(
                status_code=416,
                detail="Invalid Range header",
                headers={"Content-Range": f"bytes */{file_size}"},
            )
        start_str, end_str = match.groups()
        if start_str == "" and end_str == "":
            raise HTTPException(
                status_code=416,
                detail="Invalid Range header",
                headers={"Content-Range": f"bytes */{file_size}"},
            )
        if start_str == "":
            suffix_len = int(end_str)
            start = max(0, file_size - suffix_len)
            end = file_size - 1
        else:
            start = int(start_str)
            end = int(end_str) if end_str else file_size - 1

        if file_size == 0 or start >= file_size or end < start:
            raise HTTPException(
                status_code=416,
                detail="Requested range not satisfiable",
                headers={"Content-Range": f"bytes */{file_size}"},
            )
        end = min(end, file_size - 1)
        content_length = end - start + 1

        headers = {
            **base_headers,
            "Content-Range": f"bytes {start}-{end}/{file_size}",
            "Content-Length": str(content_length),
        }
        return StreamingResponse(
            iter_decrypted_range(full_path, start, end),
            status_code=206,
            media_type=media_type,
            headers=headers,
        )

    headers = {**base_headers, "Content-Length": str(file_size)}
    if file_size == 0:
        return Response(content=b"", status_code=200, media_type=media_type, headers=headers)
    return StreamingResponse(
        iter_decrypted_range(full_path, 0, file_size - 1),
        status_code=200,
        media_type=media_type,
        headers=headers,
    )


@app.delete("/api/recordings/{rec_id}")
def delete_recording(
    rec_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    rec = _own_or_admin_recording(db, rec_id, user)
    call_id = rec.call_id
    full_path = resolve_recording_file(rec.file_path)

    if user.role == "admin":
        db.add(
            AuditLog(
                admin_id=user.id,
                action="delete_recording",
                target_type="recording",
                target_id=rec.id,
            )
        )

    db.delete(rec)
    db.flush()

    if call_id is not None:
        remaining = db.query(Recording.id).filter(Recording.call_id == call_id).first()
        if not remaining:
            linked_call = db.get(Call, call_id)
            if linked_call:
                linked_call.has_recording = False

    db.commit()
    try:
        full_path.unlink(missing_ok=True)
    except OSError:
        pass
    return {"ok": True}


# ---------------- Admin Endpoints ----------------
@app.get("/api/admin/dashboard")
def admin_dashboard(admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    write_audit(db, admin.id, "view_dashboard", "dashboard", None)

    consented_user_ids = [
        row[0]
        for row in db.query(Consent.user_id)
        .filter(Consent.granted.is_(True), Consent.revoked_at.is_(None))
        .all()
    ]

    total_users = db.query(func.count(User.id)).filter(User.role == "user").scalar() or 0
    total_incoming_calls = (
        db.query(func.count(Call.id))
        .filter(Call.user_id.in_(consented_user_ids), Call.type == 0)
        .scalar()
        or 0
        if consented_user_ids
        else 0
    )
    total_completed_calls = (
        db.query(func.count(Call.id))
        .filter(
            Call.user_id.in_(consented_user_ids),
            or_(Call.call_status == "completed", Call.duration > 0),
        )
        .scalar()
        or 0
        if consented_user_ids
        else 0
    )
    total_recordings = (
        db.query(func.count(Recording.id))
        .filter(Recording.user_id.in_(consented_user_ids), Recording.consent_status.is_(True))
        .scalar()
        or 0
        if consented_user_ids
        else 0
    )
    total_synced_recordings = (
        db.query(func.count(Recording.id))
        .filter(
            Recording.user_id.in_(consented_user_ids),
            Recording.consent_status.is_(True),
            Recording.upload_status == "synced",
        )
        .scalar()
        or 0
        if consented_user_ids
        else 0
    )
    total_recording_duration = (
        db.query(func.coalesce(func.sum(Recording.duration), 0))
        .filter(Recording.user_id.in_(consented_user_ids), Recording.consent_status.is_(True))
        .scalar()
        or 0
        if consented_user_ids
        else 0
    )
    pending_uploads = (
        db.query(func.coalesce(func.sum(SyncTelemetry.pending_uploads), 0)).scalar() or 0
    )
    failed_uploads = (
        db.query(func.coalesce(func.sum(SyncTelemetry.failed_uploads), 0)).scalar() or 0
    )

    users = (
        db.query(User)
        .options(joinedload(User.consent), joinedload(User.telemetry))
        .filter(User.role == "user")
        .order_by(User.id.asc())
        .all()
    )
    user_summaries = []
    for u in users:
        consent_ok = bool(u.consent and u.consent.granted and u.consent.revoked_at is None)
        u_calls = db.query(func.count(Call.id)).filter(Call.user_id == u.id).scalar() or 0 if consent_ok else 0
        u_incoming = (
            db.query(func.count(Call.id)).filter(Call.user_id == u.id, Call.type == 0).scalar() or 0
            if consent_ok
            else 0
        )
        u_recs = (
            db.query(func.count(Recording.id))
            .filter(Recording.user_id == u.id, Recording.consent_status.is_(True))
            .scalar()
            or 0
            if consent_ok
            else 0
        )
        u_dur = (
            db.query(func.coalesce(func.sum(Recording.duration), 0))
            .filter(Recording.user_id == u.id, Recording.consent_status.is_(True))
            .scalar()
            or 0
            if consent_ok
            else 0
        )
        user_summaries.append(
            {
                "user_id": u.id,
                "name": u.name,
                "email": u.email,
                "phone": u.phone,
                "consent_granted": consent_ok,
                "recording_enabled": bool(consent_ok and u.consent and u.consent.recording_enabled),
                "total_calls": u_calls,
                "incoming_calls": u_incoming,
                "total_recordings": u_recs,
                "total_recording_duration": int(u_dur),
                "pending_uploads": u.telemetry.pending_uploads if u.telemetry else 0,
                "failed_uploads": u.telemetry.failed_uploads if u.telemetry else 0,
                "last_sync_at": iso(u.telemetry.last_sync_at) if u.telemetry else None,
            }
        )

    return {
        "total_users": total_users,
        "total_incoming_calls": total_incoming_calls,
        "total_completed_calls": total_completed_calls,
        "total_recordings": total_recordings,
        "total_synced_recordings": total_synced_recordings,
        "pending_uploads": int(pending_uploads),
        "failed_uploads": int(failed_uploads),
        "total_recording_duration": int(total_recording_duration),
        "users": user_summaries,
    }


@app.get("/api/admin/users")
def admin_users(admin: User = Depends(admin_only), db: Session = Depends(get_db)):
    write_audit(db, admin.id, "view_users", "users", None)
    users = db.query(User).order_by(User.id.asc()).all()
    return [user_json(u) for u in users]


@app.get("/api/admin/calls")
def admin_calls(
    search: str = "",
    call_type: Optional[str] = Query(None, alias="type"),
    user_id: Optional[int] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    admin: User = Depends(admin_only),
    db: Session = Depends(get_db),
):
    write_audit(db, admin.id, "view_calls", "calls", user_id)
    qs = (
        db.query(Call)
        .join(Consent, Consent.user_id == Call.user_id)
        .options(joinedload(Call.user))
        .filter(Consent.granted.is_(True), Consent.revoked_at.is_(None))
    )
    if user_id is not None:
        qs = qs.filter(Call.user_id == user_id)
    if call_type is not None and call_type != "":
        qs = qs.filter(Call.type == normalize_call_type(call_type))
    if search.strip():
        like = f"%{search.strip()}%"
        qs = qs.filter(or_(Call.name.ilike(like), Call.number.ilike(like)))
    items = qs.order_by(Call.date.desc()).offset(skip).limit(limit).all()
    return [ser_call(c) for c in items]


@app.get("/api/admin/recordings")
def admin_recordings(
    search: str = "",
    user_id: Optional[int] = None,
    skip: int = Query(0, ge=0),
    limit: int = Query(50, ge=1, le=200),
    admin: User = Depends(admin_only),
    db: Session = Depends(get_db),
):
    write_audit(db, admin.id, "view_recordings", "recordings", user_id)
    qs = (
        db.query(Recording)
        .join(Consent, Consent.user_id == Recording.user_id)
        .options(joinedload(Recording.call), joinedload(Recording.user))
        .filter(
            Consent.granted.is_(True),
            Consent.revoked_at.is_(None),
            Recording.consent_status.is_(True),
        )
    )
    if user_id is not None:
        qs = qs.filter(Recording.user_id == user_id)
    if search.strip():
        like = f"%{search.strip()}%"
        qs = qs.filter(Recording.name.ilike(like))
    items = qs.order_by(Recording.date.desc()).offset(skip).limit(limit).all()
    return [ser_recording(r) for r in items]


@app.get("/api/admin/audit-logs")
def admin_audit_logs(
    skip: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=500),
    admin: User = Depends(admin_only),
    db: Session = Depends(get_db),
):
    logs = (
        db.query(AuditLog)
        .order_by(AuditLog.created_at.desc())
        .offset(skip)
        .limit(limit)
        .all()
    )
    return [
        {
            "id": l.id,
            "admin_id": l.admin_id,
            "action": l.action,
            "target_type": l.target_type,
            "target_id": l.target_id,
            "created_at": iso(l.created_at),
        }
        for l in logs
    ]


# ---------------- 1-on-1 Two-Person Chat Endpoints ----------------
class ChatMessageIn(BaseModel):
    body: str


def _ser_chat_message(m: ChatMessage) -> dict:
    return {
        "id": m.id,
        "thread_id": m.thread_id,
        "sender_id": m.sender_id,
        "recipient_id": m.recipient_id,
        "body": m.body,
        "is_read": bool(m.is_read),
        "read_at": iso(m.read_at),
        "created_at": iso(m.created_at),
    }


def _thread_peer(t: ChatThread, me_id: int) -> Optional[User]:
    return t.user_two if t.user_one_id == me_id else t.user_one


def _ser_chat_thread(
    t: ChatThread,
    me_id: int,
    last_msg: Optional[ChatMessage],
    unread_count: int,
) -> dict:
    peer = _thread_peer(t, me_id)
    return {
        "id": t.id,
        "peer": user_json(peer) if peer else None,
        "last_message": last_msg.body if last_msg else None,
        "last_message_sender_id": last_msg.sender_id if last_msg else None,
        "last_message_at": iso(last_msg.created_at) if last_msg else iso(t.updated_at),
        "unread_count": unread_count,
        "created_at": iso(t.created_at),
        "updated_at": iso(t.updated_at),
    }


def _get_authorized_thread(db: Session, thread_id: int, user_id: int) -> ChatThread:
    thread = (
        db.query(ChatThread)
        .options(joinedload(ChatThread.user_one), joinedload(ChatThread.user_two))
        .filter(ChatThread.id == thread_id)
        .first()
    )
    if not thread:
        raise HTTPException(status_code=404, detail="Chat thread not found")
    if user_id not in (thread.user_one_id, thread.user_two_id):
        raise HTTPException(status_code=403, detail="Only the two participants can access this chat")
    return thread


def _thread_summary_maps(db: Session, thread_ids: List[int], me_id: int):
    if not thread_ids:
        return {}, {}
    unread_rows = (
        db.query(ChatMessage.thread_id, func.count(ChatMessage.id))
        .filter(
            ChatMessage.thread_id.in_(thread_ids),
            ChatMessage.recipient_id == me_id,
            ChatMessage.is_read.is_(False),
        )
        .group_by(ChatMessage.thread_id)
        .all()
    )
    unread_map = {tid: int(cnt) for tid, cnt in unread_rows}

    latest_ids_rows = (
        db.query(func.max(ChatMessage.id))
        .filter(ChatMessage.thread_id.in_(thread_ids))
        .group_by(ChatMessage.thread_id)
        .all()
    )
    latest_ids = [r[0] for r in latest_ids_rows if r[0] is not None]
    last_msg_map = {}
    if latest_ids:
        for msg in db.query(ChatMessage).filter(ChatMessage.id.in_(latest_ids)).all():
            last_msg_map[msg.thread_id] = msg
    return last_msg_map, unread_map


@app.get("/api/chat/unread-count")
def chat_unread_count(user: User = Depends(current_user), db: Session = Depends(get_db)):
    count = (
        db.query(func.count(ChatMessage.id))
        .filter(ChatMessage.recipient_id == user.id, ChatMessage.is_read.is_(False))
        .scalar()
        or 0
    )
    return {"unread_count": int(count)}


@app.get("/api/chat/contacts")
def chat_contacts(user: User = Depends(current_user), db: Session = Depends(get_db)):
    peers = db.query(User).filter(User.id != user.id).order_by(User.name.asc()).all()
    if user.role == "user":
        peers.sort(key=lambda p: (0 if p.role == "admin" else 1, (p.name or "").lower()))
    else:
        peers.sort(key=lambda p: (0 if p.role == "user" else 1, (p.name or "").lower()))

    threads = (
        db.query(ChatThread)
        .filter(or_(ChatThread.user_one_id == user.id, ChatThread.user_two_id == user.id))
        .all()
    )
    thread_by_peer = {
        (t.user_two_id if t.user_one_id == user.id else t.user_one_id): t
        for t in threads
    }
    last_msg_map, unread_map = _thread_summary_maps(db, [t.id for t in threads], user.id)

    result = []
    for p in peers:
        t = thread_by_peer.get(p.id)
        last_msg = last_msg_map.get(t.id) if t else None
        unread = unread_map.get(t.id, 0) if t else 0
        result.append(
            {
                **user_json(p),
                "thread_id": t.id if t else None,
                "last_message": last_msg.body if last_msg else None,
                "last_message_at": iso(last_msg.created_at) if last_msg else None,
                "unread_count": unread,
            }
        )
    return result


@app.get("/api/chat/threads")
def list_chat_threads(user: User = Depends(current_user), db: Session = Depends(get_db)):
    threads = (
        db.query(ChatThread)
        .options(joinedload(ChatThread.user_one), joinedload(ChatThread.user_two))
        .filter(or_(ChatThread.user_one_id == user.id, ChatThread.user_two_id == user.id))
        .order_by(ChatThread.updated_at.desc())
        .all()
    )
    last_msg_map, unread_map = _thread_summary_maps(db, [t.id for t in threads], user.id)
    return [
        _ser_chat_thread(t, user.id, last_msg_map.get(t.id), unread_map.get(t.id, 0))
        for t in threads
    ]


@app.post("/api/chat/threads/with/{peer_id}")
def get_or_create_chat_thread(
    peer_id: int,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    if peer_id == user.id:
        raise HTTPException(status_code=422, detail="Cannot start a chat with yourself")
    peer = db.get(User, peer_id)
    if not peer:
        raise HTTPException(status_code=404, detail="Peer user not found")

    u1, u2 = (user.id, peer_id) if user.id < peer_id else (peer_id, user.id)
    thread = (
        db.query(ChatThread)
        .options(joinedload(ChatThread.user_one), joinedload(ChatThread.user_two))
        .filter(ChatThread.user_one_id == u1, ChatThread.user_two_id == u2)
        .first()
    )
    if not thread:
        now = utcnow()
        thread = ChatThread(user_one_id=u1, user_two_id=u2, created_at=now, updated_at=now)
        db.add(thread)
        try:
            db.commit()
            db.refresh(thread)
        except IntegrityError:
            db.rollback()
            thread = (
                db.query(ChatThread)
                .filter(ChatThread.user_one_id == u1, ChatThread.user_two_id == u2)
                .first()
            )
        thread = _get_authorized_thread(db, thread.id, user.id)

    last_msg_map, unread_map = _thread_summary_maps(db, [thread.id], user.id)
    return _ser_chat_thread(thread, user.id, last_msg_map.get(thread.id), unread_map.get(thread.id, 0))


def _create_chat_message(
    db: Session,
    thread: ChatThread,
    sender_id: int,
    raw_body: str,
) -> ChatMessage:
    body = (raw_body or "").strip()
    if not body:
        raise HTTPException(status_code=422, detail="Message cannot be empty")
    if len(body) > 4000:
        raise HTTPException(status_code=422, detail="Message is too long (max 4000 characters)")

    recipient_id = thread.user_two_id if thread.user_one_id == sender_id else thread.user_one_id
    now = utcnow()
    msg = ChatMessage(
        thread_id=thread.id,
        sender_id=sender_id,
        recipient_id=recipient_id,
        body=body,
        is_read=False,
        created_at=now,
    )
    thread.updated_at = now
    db.add(msg)
    db.commit()
    db.refresh(msg)
    return msg


def _mark_messages_read_for_user(
    db: Session,
    thread_id: int,
    reader_id: int,
    messages: Optional[List[ChatMessage]] = None,
) -> List[int]:
    now = utcnow()
    read_ids: List[int] = []
    if messages is not None:
        for m in messages:
            if m.recipient_id == reader_id and not m.is_read:
                m.is_read = True
                m.read_at = now
                read_ids.append(m.id)
    else:
        unread = (
            db.query(ChatMessage)
            .filter(
                ChatMessage.thread_id == thread_id,
                ChatMessage.recipient_id == reader_id,
                ChatMessage.is_read.is_(False),
            )
            .all()
        )
        for m in unread:
            m.is_read = True
            m.read_at = now
            read_ids.append(m.id)
    if read_ids:
        db.commit()
    return read_ids


@app.get("/api/chat/threads/{thread_id}/messages")
def get_chat_messages(
    thread_id: int,
    after_id: int = Query(0, ge=0),
    limit: int = Query(100, ge=1, le=200),
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    thread = _get_authorized_thread(db, thread_id, user.id)
    qs = db.query(ChatMessage).filter(ChatMessage.thread_id == thread.id)
    if after_id > 0:
        qs = qs.filter(ChatMessage.id > after_id)
    messages = qs.order_by(ChatMessage.id.asc()).limit(limit).all()

    # Fast path for incremental polls with no new messages: avoid 3 extra summary queries.
    if after_id > 0 and not messages:
        return {
            "thread": _ser_chat_thread(thread, user.id, None, 0),
            "messages": [],
        }

    read_ids = _mark_messages_read_for_user(db, thread.id, user.id, messages)
    if read_ids:
        peer_id = thread.user_two_id if thread.user_one_id == user.id else thread.user_one_id
        chat_ws_manager.notify_from_sync(
            peer_id,
            {
                "type": "read",
                "thread_id": thread.id,
                "reader_id": user.id,
                "message_ids": read_ids,
            },
        )

    last_msg_map, unread_map = _thread_summary_maps(db, [thread.id], user.id)
    return {
        "thread": _ser_chat_thread(thread, user.id, last_msg_map.get(thread.id), unread_map.get(thread.id, 0)),
        "messages": [_ser_chat_message(m) for m in messages],
    }


@app.post("/api/chat/threads/{thread_id}/messages")
def send_chat_message(
    thread_id: int,
    data: ChatMessageIn,
    user: User = Depends(current_user),
    db: Session = Depends(get_db),
):
    thread = _get_authorized_thread(db, thread_id, user.id)
    msg = _create_chat_message(db, thread, user.id, data.body)
    payload = _ser_chat_message(msg)
    event = {"type": "message", "thread_id": thread.id, "message": payload}
    chat_ws_manager.notify_from_sync(msg.recipient_id, event)
    chat_ws_manager.notify_from_sync(user.id, event)
    return payload


@app.websocket("/ws/chat")
async def chat_websocket(ws: WebSocket, token: Optional[str] = Query(None)):
    uid = user_id_from_token(token)
    if uid is None:
        await ws.close(code=1008)
        return

    db = SessionLocal()
    try:
        user = db.get(User, uid)
        if not user:
            await ws.close(code=1008)
            return
    finally:
        db.close()

    await chat_ws_manager.connect(uid, ws)
    try:
        await ws.send_json({"type": "connected", "user_id": uid})
        while True:
            data = await ws.receive_json()
            if not isinstance(data, dict):
                continue
            msg_type = data.get("type")
            if msg_type == "ping":
                await ws.send_json({"type": "pong"})
                continue

            if msg_type == "send":
                tid = data.get("thread_id")
                body = data.get("body", "")
                client_msg_id = data.get("client_msg_id")
                if not isinstance(tid, int):
                    await ws.send_json({"type": "error", "detail": "Invalid thread_id", "client_msg_id": client_msg_id})
                    continue

                def _do_send():
                    s = SessionLocal()
                    try:
                        thread = _get_authorized_thread(s, tid, uid)
                        created = _create_chat_message(s, thread, uid, str(body))
                        return _ser_chat_message(created)
                    finally:
                        s.close()

                try:
                    payload = await asyncio.to_thread(_do_send)
                except HTTPException as exc:
                    await ws.send_json({"type": "error", "detail": exc.detail, "client_msg_id": client_msg_id})
                    continue

                event = {
                    "type": "message",
                    "thread_id": tid,
                    "message": payload,
                    "client_msg_id": client_msg_id,
                }
                await chat_ws_manager.send_to_user(payload["recipient_id"], {"type": "message", "thread_id": tid, "message": payload})
                await chat_ws_manager.send_to_user(uid, event)

            elif msg_type == "mark_read":
                tid = data.get("thread_id")
                if not isinstance(tid, int):
                    continue

                def _do_read():
                    s = SessionLocal()
                    try:
                        thread = _get_authorized_thread(s, tid, uid)
                        read_ids = _mark_messages_read_for_user(s, thread.id, uid)
                        peer_id = thread.user_two_id if thread.user_one_id == uid else thread.user_one_id
                        return read_ids, peer_id
                    finally:
                        s.close()

                try:
                    read_ids, peer_id = await asyncio.to_thread(_do_read)
                except HTTPException:
                    continue
                if read_ids:
                    await chat_ws_manager.send_to_user(
                        peer_id,
                        {
                            "type": "read",
                            "thread_id": tid,
                            "reader_id": uid,
                            "message_ids": read_ids,
                        },
                    )
    except WebSocketDisconnect:
        pass
    finally:
        chat_ws_manager.disconnect(uid, ws)
