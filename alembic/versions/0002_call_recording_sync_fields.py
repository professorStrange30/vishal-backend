"""Add call status/start/end, recording sync/consent/encryption fields, and sync_telemetry

Revision ID: 0002_call_recording_sync_fields
Revises: 0001_initial_schema
Create Date: 2026-12-09 16:35:00.000000
"""
from typing import Sequence, Union

from alembic import op
import sqlalchemy as sa


revision: str = "0002_call_recording_sync_fields"
down_revision: Union[str, None] = "0001_initial_schema"
branch_labels: Union[str, Sequence[str], None] = None
depends_on: Union[str, Sequence[str], None] = None


def upgrade() -> None:
    op.add_column(
        "consents",
        sa.Column("recording_enabled", sa.Boolean(), nullable=False, server_default=sa.text("false")),
    )
    op.add_column(
        "calls",
        sa.Column("call_status", sa.String(length=32), nullable=False, server_default="completed"),
    )
    op.add_column("calls", sa.Column("start_time", sa.DateTime(), nullable=True))
    op.add_column("calls", sa.Column("end_time", sa.DateTime(), nullable=True))

    op.add_column(
        "recordings",
        sa.Column("upload_status", sa.String(length=32), nullable=False, server_default="synced"),
    )
    op.add_column(
        "recordings",
        sa.Column("consent_status", sa.Boolean(), nullable=False, server_default=sa.text("true")),
    )
    op.add_column(
        "recordings",
        sa.Column("encrypted", sa.Boolean(), nullable=False, server_default=sa.text("true")),
    )

    op.create_table(
        "sync_telemetry",
        sa.Column("id", sa.Integer(), primary_key=True),
        sa.Column("user_id", sa.Integer(), sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
        sa.Column("pending_uploads", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("failed_uploads", sa.Integer(), nullable=False, server_default="0"),
        sa.Column("last_error", sa.String(length=512), nullable=True),
        sa.Column("last_sync_at", sa.DateTime(), nullable=True),
        sa.Column("updated_at", sa.DateTime(), nullable=False),
    )
    op.create_index("ix_sync_telemetry_id", "sync_telemetry", ["id"])
    op.create_index("ix_sync_telemetry_user_id", "sync_telemetry", ["user_id"], unique=True)


def downgrade() -> None:
    op.drop_table("sync_telemetry")
    op.drop_column("recordings", "encrypted")
    op.drop_column("recordings", "consent_status")
    op.drop_column("recordings", "upload_status")
    op.drop_column("calls", "end_time")
    op.drop_column("calls", "start_time")
    op.drop_column("calls", "call_status")
    op.drop_column("consents", "recording_enabled")
