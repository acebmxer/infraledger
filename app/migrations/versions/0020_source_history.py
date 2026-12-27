"""history of what is only on the page of a source: templates and backup jobs"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("changes", sa.Column("source_id", sa.BigInteger(), nullable=True))
    op.create_foreign_key(op.f("fk_changes_source_id"), "changes", "sources", ["source_id"], ["id"])
    op.create_index(op.f("ix_changes_source_id"), "changes", ["source_id"])
    op.alter_column("changes", "asset_id", nullable=True)
    op.create_check_constraint(
        op.f("ck_changes_about"), "changes", "num_nonnulls(asset_id, source_id) = 1"
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
