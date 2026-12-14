from datetime import datetime, timezone
from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Column,
    DateTime,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
)
from sqlalchemy.orm import relationship

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class User(Base):
    __tablename__ = "users"

    id = Column(Integer, primary_key=True, index=True)
    name = Column(String(255), nullable=False)
    email = Column(String(255), unique=True, index=True, nullable=True)
    phone = Column(String(64), unique=True, index=True, nullable=True)
    password = Column(String(255), nullable=False)
    role = Column(String(32), nullable=False, default="user")  # user | admin
    created_at = Column(DateTime, nullable=False, default=utcnow)

    consent = relationship("Consent", back_populates="user", uselist=False, cascade="all, delete-orphan")
    calls = relationship("Call", back_populates="user", cascade="all, delete-orphan")
    recordings = relationship("Recording", back_populates="user", cascade="all, delete-orphan")
    telemetry = relationship("SyncTelemetry", back_populates="user", uselist=False, cascade="all, delete-orphan")


class PasswordReset(Base):
    __tablename__ = "password_resets"

    id = Column(Integer, primary_key=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    token_hash = Column(String(128), nullable=False, index=True)
    expires_at = Column(DateTime, nullable=False)
    used = Column(Boolean, nullable=False, default=False)


class Consent(Base):
    __tablename__ = "consents"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    granted = Column(Boolean, nullable=False, default=False)
    recording_enabled = Column(Boolean, nullable=False, default=False)
    granted_at = Column(DateTime, nullable=True)
    revoked_at = Column(DateTime, nullable=True)

    user = relationship("User", back_populates="consent")


class Call(Base):
    __tablename__ = "calls"

    id = Column(Integer, primary_key=True, index=True)
    client_uuid = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    name = Column(String(255), nullable=False, default="Unknown")
    number = Column(String(64), nullable=False, index=True)
    type = Column(Integer, nullable=False, default=0)  # 0=incoming, 1=outgoing, 2=missed
    call_status = Column(String(32), nullable=False, default="completed")  # ringing | answered | completed | missed
    start_time = Column(DateTime, nullable=True)
    end_time = Column(DateTime, nullable=True)
    date = Column(DateTime, nullable=False, index=True)
    duration = Column(Integer, nullable=False, default=0)
    has_recording = Column(Boolean, nullable=False, default=False)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    user = relationship("User", back_populates="calls")
    recordings = relationship("Recording", back_populates="call")


class Recording(Base):
    __tablename__ = "recordings"

    id = Column(Integer, primary_key=True, index=True)
    client_uuid = Column(String(64), unique=True, nullable=False, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    call_id = Column(Integer, ForeignKey("calls.id", ondelete="SET NULL"), nullable=True, index=True)
    name = Column(String(255), nullable=False, default="Recording")
    date = Column(DateTime, nullable=False, index=True)
    duration = Column(Integer, nullable=False, default=0)
    file_path = Column(String(512), nullable=False)
    size = Column(BigInteger, nullable=False, default=0)
    mime_type = Column(String(128), nullable=True)
    upload_status = Column(String(32), nullable=False, default="synced")
    consent_status = Column(Boolean, nullable=False, default=True)
    encrypted = Column(Boolean, nullable=False, default=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)

    user = relationship("User", back_populates="recordings")
    call = relationship("Call", back_populates="recordings")


class SyncTelemetry(Base):
    __tablename__ = "sync_telemetry"

    id = Column(Integer, primary_key=True, index=True)
    user_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), unique=True, nullable=False, index=True)
    pending_uploads = Column(Integer, nullable=False, default=0)
    failed_uploads = Column(Integer, nullable=False, default=0)
    last_error = Column(String(512), nullable=True)
    last_sync_at = Column(DateTime, nullable=True)
    updated_at = Column(DateTime, nullable=False, default=utcnow)

    user = relationship("User", back_populates="telemetry")


class AuditLog(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, index=True)
    admin_id = Column(Integer, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    action = Column(String(64), nullable=False, index=True)
    target_type = Column(String(64), nullable=False)
    target_id = Column(Integer, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)


class ChatThread(Base):
    """Strictly two-person direct chat thread between user_one_id and user_two_id."""

    __tablename__ = "chat_threads"
    __table_args__ = (
        UniqueConstraint("user_one_id", "user_two_id", name="uq_chat_thread_pair"),
        CheckConstraint("user_one_id < user_two_id", name="ck_chat_thread_pair_order"),
    )

    id = Column(Integer, primary_key=True, index=True)
    user_one_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    user_two_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    created_at = Column(DateTime, nullable=False, default=utcnow)
    updated_at = Column(DateTime, nullable=False, default=utcnow)

    user_one = relationship("User", foreign_keys=[user_one_id])
    user_two = relationship("User", foreign_keys=[user_two_id])
    messages = relationship("ChatMessage", back_populates="thread", cascade="all, delete-orphan")


class ChatMessage(Base):
    __tablename__ = "chat_messages"

    id = Column(Integer, primary_key=True, index=True)
    thread_id = Column(Integer, ForeignKey("chat_threads.id", ondelete="CASCADE"), nullable=False, index=True)
    sender_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    recipient_id = Column(Integer, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True)
    body = Column(Text, nullable=False)
    is_read = Column(Boolean, nullable=False, default=False)
    read_at = Column(DateTime, nullable=True)
    created_at = Column(DateTime, nullable=False, default=utcnow, index=True)

    thread = relationship("ChatThread", back_populates="messages")
    sender = relationship("User", foreign_keys=[sender_id])
