"""Match confidence, fixed-version check, ATI score on findings; criticality/environment/owner on machines

Revision ID: 0005
Revises: 0004
Create Date: 2026-12-04
"""
import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("threat_matches", sa.Column("confidence", sa.Text, nullable=False, server_default="low"))
    op.add_column("threat_matches", sa.Column("fix_check", sa.Text, nullable=False, server_default="unknown"))
    op.add_column("threat_matches", sa.Column("ati_score", sa.Float))
    op.add_column("machines", sa.Column("criticality", sa.Text))
    op.add_column("machines", sa.Column("environment", sa.Text))
    op.add_column("machines", sa.Column("asset_owner", sa.Text))


def downgrade() -> None:
    for c in ("asset_owner", "environment", "criticality"):
        op.drop_column("machines", c)
    for c in ("ati_score", "fix_check", "confidence"):
        op.drop_column("threat_matches", c)
