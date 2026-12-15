"""Own threat-intelligence store for the agent crew (CVE facts, product fetch log, run log)

Revision ID: 0007
Revises: 0006
Create Date: 2026-12-15
"""
import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "ti_cves",
        sa.Column("cve_id", sa.Text, primary_key=True),
        sa.Column("vendor", sa.Text),
        sa.Column("product", sa.Text),
        sa.Column("description", sa.Text),
        sa.Column("published", sa.DateTime(timezone=True)),
        sa.Column("cvss_v3", sa.Float),
        sa.Column("severity", sa.Text),
        sa.Column("epss", sa.Float),
        sa.Column("is_cisa_kev", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("kev_added", sa.Text),
        sa.Column("has_public_poc", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("has_nuclei", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("has_metasploit", sa.Boolean, nullable=False, server_default=sa.false()),
        sa.Column("exploit_links", postgresql.JSONB),
        sa.Column("risk_score", sa.Float),
        sa.Column("score_parts", postgresql.JSONB),
        sa.Column("sources", postgresql.JSONB),   # which feeds supplied this row: ["nvd", "kev", "epss", ...]
        sa.Column("updated_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.create_index("ix_ti_cves_product", "ti_cves", ["product"])
    op.create_index("ix_ti_cves_vendor", "ti_cves", ["vendor"])
    op.create_table(
        "ti_products",
        sa.Column("term", sa.Text, primary_key=True),
        sa.Column("fetched_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("cve_count", sa.Integer, nullable=False, server_default="0"),
    )
    op.create_table(
        "ti_runs",
        sa.Column("id", sa.BigInteger, primary_key=True, autoincrement=True),
        sa.Column("started_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.Column("state", sa.Text, nullable=False),
        sa.Column("steps", postgresql.JSONB),
    )


def downgrade() -> None:
    op.drop_table("ti_runs")
    op.drop_table("ti_products")
    op.drop_table("ti_cves")
