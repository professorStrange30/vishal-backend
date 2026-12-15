import re
from datetime import timedelta
from typing import Optional

import bcrypt
import jwt
from fastapi import Depends, Header, HTTPException, Query
from sqlalchemy import or_
from sqlalchemy.orm import Session

from app.config import ACCESS_TOKEN_EXPIRE_DAYS, ALGORITHM, SECRET_KEY
from app.database import get_db
from app.models import Consent, User, utcnow

DEFAULT_COUNTRY_CODE = "+91"


def norm_phone(p: str) -> str:
    return re.sub(r"[^\d+]", "", p or "")


def phone_variants(p: str) -> list:
    """Return the phone in the forms it may be stored in (with/without country code)."""
    n = norm_phone(p)
    if not n:
        return []
    variants = {n}
    if n.startswith("+"):
        variants.add(n[len(DEFAULT_COUNTRY_CODE):] if n.startswith(DEFAULT_COUNTRY_CODE) else n.lstrip("+"))
    else:
        variants.add(DEFAULT_COUNTRY_CODE + n.lstrip("0"))
    return [v for v in variants if v]


def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed: str) -> bool:
    if not password or not hashed:
        return False
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed.encode("utf-8"))
    except ValueError:
        # Malformed hash (e.g. plain text in the DB) or over-long password:
        # treat as a failed login (401) instead of crashing with a 500.
        return False


def make_token(user: User) -> str:
    payload = {
        "id": user.id,
        "role": user.role,
        "exp": utcnow() + timedelta(days=ACCESS_TOKEN_EXPIRE_DAYS),
    }
    return jwt.encode(payload, SECRET_KEY, algorithm=ALGORITHM)


def find_user(db: Session, identifier: str) -> Optional[User]:
    identifier = (identifier or "").strip()
    if not identifier:
        return None
    if "@" in identifier:
        return db.query(User).filter(User.email == identifier.lower()).first()
    variants = phone_variants(identifier)
    if not variants:
        return None
    return db.query(User).filter(or_(*[User.phone == v for v in variants])).first()


def user_id_from_token(raw: Optional[str]) -> Optional[int]:
    if not raw:
        return None
    try:
        payload = jwt.decode(raw, SECRET_KEY, algorithms=[ALGORITHM])
    except jwt.PyJWTError:
        return None
    uid = payload.get("id")
    return int(uid) if uid is not None else None


def current_user(
    authorization: Optional[str] = Header(None),
    token: Optional[str] = Query(None),
    db: Session = Depends(get_db),
) -> User:
    raw = authorization[7:] if authorization and authorization.startswith("Bearer ") else token
    if not raw:
        raise HTTPException(status_code=401, detail="Not authenticated")
    user_id = user_id_from_token(raw)
    if user_id is None:
        raise HTTPException(status_code=401, detail="Invalid or expired token")

    user = db.get(User, user_id)
    if not user:
        raise HTTPException(status_code=401, detail="User not found")
    return user


def admin_only(user: User = Depends(current_user)) -> User:
    if user.role != "admin":
        raise HTTPException(status_code=403, detail="Admin access required")
    return user


def require_active_consent(user: User = Depends(current_user), db: Session = Depends(get_db)) -> User:
    consent = db.query(Consent).filter(Consent.user_id == user.id).first()
    if not consent or not consent.granted or consent.revoked_at is not None:
        raise HTTPException(
            status_code=403,
            detail="Explicit user consent is required before sharing call logs or recordings.",
        )
    return user