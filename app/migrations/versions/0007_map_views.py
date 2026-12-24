"""where each person put things on the network map"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0007"
down_revision = "0006"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column(
        "users", sa.Column("map_layout", sa.String(), server_default="cables", nullable=False)
    )
    op.create_table(
        "map_views",
        sa.Column("user_id", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("layout", sa.String(), nullable=False),
        sa.Column("places", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.ForeignKeyConstraint(
            ["user_id"], ["users.id"], name=op.f("fk_map_views_user_id"), ondelete="CASCADE"
        ),
        sa.PrimaryKeyConstraint("user_id", "layout", name=op.f("pk_map_views")),
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
