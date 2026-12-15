"""OSINT radar: Hacker News mentions of CVEs and recent ransomware victims

Revision ID: 0008
Revises: 0007
Create Date: 2026-12-15
"""
import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ti_osint",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column("kind", sa.Text, nullable=False),          # 'hn' | 'ransomware'
        sa.Column("cve_id", sa.Text),
        sa.Column("title", sa.Text, nullable=False),
        sa.Column("url", sa.Text, nullable=False),
        sa.Column("detail", sa.Text),                          # HN: author; ransomware: group / sector / country
        sa.Column("score", sa.Integer),                        # HN points
        sa.Column("seen_at", sa.DateTime(timezone=True)),      # when it was published / discovered
        sa.Column("fetched_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.UniqueConstraint("kind", "url", name="uq_ti_osint_url"),
    )
    op.create_index("ix_ti_osint_cve", "ti_osint", ["cve_id"])


def downgrade() -> None:
    op.drop_table("ti_osint")
