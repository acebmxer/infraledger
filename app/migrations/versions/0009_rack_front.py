"""a device is on the front of a rack, unless someone says otherwise"""

from __future__ import annotations

import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # 0008 put every device on both sides, which nobody chose.
    op.execute("UPDATE rack_places SET side = 'front' WHERE side = 'both'")
    op.alter_column(
        "rack_places", "side", server_default="front", existing_type=sa.String(), nullable=False
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
