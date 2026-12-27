"""containers as assets, a kind that no version before this one can show"""

from __future__ import annotations

revision = "0019"
down_revision = "0018"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # No table changes. With this number an older version refuses the database, instead of ending
    # in an error on every page that has a container.
    pass


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
