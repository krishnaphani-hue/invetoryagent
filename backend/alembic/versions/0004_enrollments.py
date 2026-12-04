"""Machine enrollment: new machines that asked for the agent, the decision, and the approval

Revision ID: 0004
Revises: 0003
Create Date: 2026-12-02
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "enrollments",
        sa.Column("id", postgresql.UUID(as_uuid=True), primary_key=True),
        sa.Column("created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("hostname", sa.Text),
        sa.Column("remote_addr", sa.Text),
        sa.Column("facts", postgresql.JSONB, nullable=False),
        sa.Column("plan", postgresql.JSONB, nullable=False),
        sa.Column("variant", sa.Text),
        sa.Column("status", sa.Text, nullable=False),
        sa.Column("decided_at", sa.DateTime(timezone=True)),
        sa.Column("package_sha256", sa.Text),
        sa.Column("package_bytes", sa.Integer),
        sa.Column("downloads", sa.Integer, nullable=False, server_default="0"),
    )
    op.create_index("ix_enrollments_created_at", "enrollments", ["created_at"])


def downgrade() -> None:
    op.drop_index("ix_enrollments_created_at", table_name="enrollments")
    op.drop_table("enrollments")
