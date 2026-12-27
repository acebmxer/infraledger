"""the stored logins that a network discovery tries on what it finds"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_logins",
        sa.Column("source_id", sa.BigInteger(), nullable=False),
        sa.Column("credential_id", sa.Uuid(), nullable=False),
        sa.ForeignKeyConstraint(
            ["source_id"], ["sources.id"], op.f("fk_source_logins_source_id"), ondelete="CASCADE"
        ),
        sa.ForeignKeyConstraint(
            ["credential_id"],
            ["credentials.id"],
            op.f("fk_source_logins_credential_id"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("source_id", "credential_id", name=op.f("pk_source_logins")),
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
