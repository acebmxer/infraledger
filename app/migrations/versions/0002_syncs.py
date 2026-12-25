"""what the syncs need: state per source, run and record, and the source's ID per part"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0002"
down_revision = "0001"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("sources", sa.Column("live_since", sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "sources",
        sa.Column(
            "status",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )
    op.add_column(
        "sync_runs", sa.Column("cause", sa.String(), server_default="schedule", nullable=False)
    )
    op.create_check_constraint(
        op.f("ck_sync_runs_cause"),
        "sync_runs",
        "cause IN ('schedule', 'request', 'event', 'check')",
    )
    op.create_index(
        "uq_sync_runs_queued",
        "sync_runs",
        ["source_id"],
        unique=True,
        postgresql_where=sa.text("state = 'queued'"),
    )
    op.add_column("components", sa.Column("external_id", sa.String(), nullable=True))
    op.create_index(
        "uq_components_reported",
        "components",
        ["asset_id", "source_id", "external_id"],
        unique=True,
        postgresql_where=sa.text("removed_on IS NULL"),
    )
    for name in ("missing_since", "delete_seen_at", "gone_at"):
        op.add_column("source_records", sa.Column(name, sa.DateTime(timezone=True), nullable=True))
    op.add_column(
        "source_records",
        sa.Column("missing_runs", sa.Integer(), server_default="0", nullable=False),
    )
    op.create_index(op.f("ix_changes_sync_run_id"), "changes", ["sync_run_id"], unique=False)


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
