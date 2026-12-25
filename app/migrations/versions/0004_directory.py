"""what is kept about people can be deleted after a time, although the history cannot"""

from __future__ import annotations

from alembic import op

revision = "0004"
down_revision = "0003"
branch_labels = None
depends_on = None


def upgrade() -> None:
    # Only app/assets.py forget_people() sets this, for one transaction. Altering an entry
    # stays impossible, and so does deleting one that is not about a person.
    op.execute(
        """
        CREATE OR REPLACE FUNCTION refuse_history_edit() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            IF TG_OP = 'DELETE' AND current_setting('infraledger.forget', true) = 'on' AND (
                OLD.subject IN ('Has member', 'Managed by') OR EXISTS (
                    SELECT 1 FROM assets WHERE id = OLD.asset_id AND kind = 'ad_user'
                )
            ) THEN
                RETURN OLD;
            END IF;
            RAISE EXCEPTION 'the change history cannot be altered or deleted';
        END $$
        """
    )


def downgrade() -> None:
    raise NotImplementedError("restore a backup to go back to an older version")
