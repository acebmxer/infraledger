"""assets that are the same thing: joins, and pairs that may be or are not"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0003"
down_revision = "0002"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.add_column("assets", sa.Column("joined_to_id", sa.BigInteger(), nullable=True))
    op.create_foreign_key(
        op.f("fk_assets_joined_to_id"), "assets", "assets", ["joined_to_id"], ["id"]
    )
    op.create_index(op.f("ix_assets_joined_to_id"), "assets", ["joined_to_id"], unique=False)
    op.drop_constraint(op.f("ck_assets_status"), "assets", type_="check")
    op.create_check_constraint(
        op.f("ck_assets_status"), "assets", "status IN ('active', 'retired', 'joined')"
    )
    op.create_check_constraint(
        op.f("ck_assets_joined"), "assets", "(status = 'joined') = (joined_to_id IS NOT NULL)"
    )
    op.create_table(
        "joins",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("kept_id", sa.BigInteger(), nullable=False),
        sa.Column("absorbed_id", sa.BigInteger(), nullable=False),
        sa.Column("at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False),
        sa.Column("actor", sa.String(), nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column("moved", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("undone_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("undone_by", sa.String(), server_default="", nullable=False),
        sa.CheckConstraint("kept_id <> absorbed_id", name=op.f("ck_joins_not_itself")),
        sa.ForeignKeyConstraint(["absorbed_id"], ["assets.id"], name=op.f("fk_joins_absorbed_id")),
        sa.ForeignKeyConstraint(["kept_id"], ["assets.id"], name=op.f("fk_joins_kept_id")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_joins")),
    )
    op.create_index(op.f("ix_joins_kept_id"), "joins", ["kept_id"], unique=False)
    op.create_index(
        "uq_joins_absorbed",
        "joins",
        ["absorbed_id"],
        unique=True,
        postgresql_where=sa.text("undone_at IS NULL"),
    )
    op.create_table(
        "asset_pairs",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("first_id", sa.BigInteger(), nullable=False),
        sa.Column("second_id", sa.BigInteger(), nullable=False),
        sa.Column("state", sa.String(), server_default="open", nullable=False),
        sa.Column("reason", sa.String(), nullable=False),
        sa.Column(
            "created_at", sa.DateTime(timezone=True), server_default=sa.func.now(), nullable=False
        ),
        sa.Column("decided_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("decided_by", sa.String(), server_default="", nullable=False),
        sa.CheckConstraint("first_id < second_id", name=op.f("ck_asset_pairs_order")),
        sa.CheckConstraint("state IN ('open', 'rejected')", name=op.f("ck_asset_pairs_state")),
        sa.ForeignKeyConstraint(["first_id"], ["assets.id"], name=op.f("fk_asset_pairs_first_id")),
        sa.ForeignKeyConstraint(
            ["second_id"], ["assets.id"], name=op.f("fk_asset_pairs_second_id")
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_asset_pairs")),
        sa.UniqueConstraint("first_id", "second_id", name="uq_asset_pairs_pair"),
    )
    op.create_index(op.f("ix_asset_pairs_second_id"), "asset_pairs", ["second_id"], unique=False)


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
