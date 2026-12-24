"""panels in a rack, and which side of it something is on"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0009 makes it the front.
    op.add_column(
        "rack_places", sa.Column("side", sa.String(), server_default="both", nullable=False)
    )
    op.create_check_constraint(
        op.f("ck_rack_places_side"), "rack_places", "side IN ('both', 'front', 'back')"
    )
    op.create_table(
        "rack_panels",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("rack_id", sa.BigInteger(), nullable=False),
        sa.Column("kind", sa.String(), nullable=False),
        sa.Column("ports", sa.Integer(), nullable=True),
        sa.Column("unit", sa.Integer(), nullable=False),
        sa.Column("height", sa.Integer(), nullable=False),
        sa.Column("side", sa.String(), nullable=False),
        sa.CheckConstraint(
            "kind IN ('patch', 'blank', 'passthrough')", name=op.f("ck_rack_panels_kind")
        ),
        sa.CheckConstraint(
            "(kind = 'patch') = (ports IS NOT NULL)", name=op.f("ck_rack_panels_ports")
        ),
        sa.CheckConstraint("side IN ('front', 'back')", name=op.f("ck_rack_panels_side")),
        sa.CheckConstraint("unit >= 1 AND height >= 1", name=op.f("ck_rack_panels_units")),
        sa.ForeignKeyConstraint(["rack_id"], ["assets.id"], name=op.f("fk_rack_panels_rack_id")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_rack_panels")),
    )
    op.create_index(op.f("ix_rack_panels_rack_id"), "rack_panels", ["rack_id"], unique=False)


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
