"""after how many days lines of the activity log are deleted"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0015"
down_revision = "0014"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("preferences", sa.Column("activity_days", sa.Integer(), nullable=True))
    # The worker looks for old ones every minute.
    op.create_index(op.f("ix_audit_events_at"), "audit_events", ["at"])


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
