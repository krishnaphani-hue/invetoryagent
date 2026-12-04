"""AI name translator: cache of application name -> NVD vendor:product, and the source of each finding

Revision ID: 0003
Revises: 0002
Create Date: 2026-11-26
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "threat_product_aliases",
        sa.Column("software_name", sa.Text, primary_key=True),
        sa.Column("vendor", sa.Text),
        sa.Column("product", sa.Text),
        sa.Column("confidence", sa.Float),
        sa.Column("model", sa.Text),
        sa.Column("resolved_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
    )
    op.add_column("threat_matches", sa.Column("match_source", sa.Text, nullable=False, server_default="name"))


def downgrade() -> None:
    op.drop_column("threat_matches", "match_source")
    op.drop_table("threat_product_aliases")
