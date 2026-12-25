"""where each device is in a rack"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "rack_places",
        sa.Column("asset_id", sa.BigInteger(), autoincrement=False, nullable=False),
        sa.Column("rack_id", sa.BigInteger(), nullable=False),
        sa.Column("unit", sa.Integer(), nullable=False),
        sa.Column("height", sa.Integer(), nullable=False),
        sa.CheckConstraint("asset_id <> rack_id", name=op.f("ck_rack_places_not_itself")),
        sa.CheckConstraint("unit >= 1 AND height >= 1", name=op.f("ck_rack_places_units")),
        sa.ForeignKeyConstraint(["asset_id"], ["assets.id"], name=op.f("fk_rack_places_asset_id")),
        sa.ForeignKeyConstraint(["rack_id"], ["assets.id"], name=op.f("fk_rack_places_rack_id")),
        sa.PrimaryKeyConstraint("asset_id", name=op.f("pk_rack_places")),
    )
    op.create_index(op.f("ix_rack_places_rack_id"), "rack_places", ["rack_id"], unique=False)


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
