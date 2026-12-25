"""several ways to read one device"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision = "0006"
down_revision = "0005"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.create_table(
        "source_ways",
        sa.Column("id", sa.BigInteger(), sa.Identity(always=True), nullable=False),
        sa.Column("source_id", sa.BigInteger(), nullable=False),
        sa.Column("way", sa.String(), nullable=False),
        sa.Column("credential_id", sa.Uuid(), nullable=True),
        sa.Column(
            "settings",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("said", postgresql.JSONB(astext_type=sa.Text()), nullable=True),
        sa.Column("read_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("error", sa.String(), server_default="", nullable=False),
        sa.Column("refusals", sa.Integer(), server_default="0", nullable=False),
        sa.Column("refused_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["source_id"],
            ["sources.id"],
            name=op.f("fk_source_ways_source_id"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["credential_id"],
            ["credentials.id"],
            name=op.f("fk_source_ways_credential_id"),
            ondelete="RESTRICT",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_source_ways")),
        sa.UniqueConstraint("source_id", "way", name="uq_source_ways_way"),
    )
    # A computer over SSH or a device over SNMP becomes a device with that one way.
    op.execute(
        """
        INSERT INTO source_ways (source_id, way, credential_id, settings)
        SELECT id, kind, credential_id, settings - 'host' - 'interval_minutes'
        FROM sources WHERE kind IN ('ssh', 'snmp')
        """
    )
    op.execute(
        """
        UPDATE sources
        SET kind = 'device', credential_id = NULL, settings = settings - 'port' - 'host_key'
        WHERE kind IN ('ssh', 'snmp')
        """
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
