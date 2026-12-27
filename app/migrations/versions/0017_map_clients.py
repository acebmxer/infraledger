"""clients on the network map, and its folded branches"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0017"
down_revision = "0016"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users", sa.Column("map_clients", sa.Boolean(), server_default="false", nullable=False)
    )
    op.add_column(
        "map_views",
        sa.Column(
            "folded",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
