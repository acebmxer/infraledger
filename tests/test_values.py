"""Which value is shown when a person and several sources each have one."""

from __future__ import annotations

import datetime as dt

from app.assets import Actor, create, edit
from app.models import AssetValue, Source

WHO = Actor("someone")


def _synced_asset(db):
    """A device two sources describe; the second one ranks higher."""
    asset = create(db, "device", {"name": "box"}, WHO, installed_on="", today=dt.date(2026, 1, 1))
    low, high = Source(name="low", kind="t", rank=200), Source(name="high", kind="t", rank=10)
    db.add_all([low, high])
    db.flush()
    for source, model in ((low, "Low"), (high, "High")):
        asset.values.append(AssetValue(field="model", source=source, value=model))
    asset.values.append(AssetValue(field="os", source=low, value="Linux"))
    db.flush()
    edit(db, asset, {"purpose": "test"}, WHO, revision="1")  # recalculates what is shown
    db.commit()
    return asset


def _own(asset) -> dict[str, str]:
    return {value.field: value.value for value in asset.values if value.source_id is None}


def test_the_best_ranked_source_is_shown(db):
    asset = _synced_asset(db)
    assert (asset.shown["model"], asset.shown["os"]) == ("High", "Linux")


def test_a_persons_value_wins_and_removing_it_shows_the_source_again(db):
    asset = _synced_asset(db)
    edit(db, asset, {"model": "Mine"}, WHO, revision=str(asset.revision))
    assert asset.shown["model"] == "Mine"
    synced = [v.value for v in asset.values if v.field == "model" and v.source_id]
    assert sorted(synced) == ["High", "Low"]
    edit(db, asset, {"model": ""}, WHO, revision=str(asset.revision))
    assert asset.shown["model"] == "High"


def test_saving_a_form_does_not_freeze_synced_values(db):
    asset = _synced_asset(db)
    edit(db, asset, dict(asset.shown) | {"owner": "IT"}, WHO, revision=str(asset.revision))
    assert set(_own(asset)) == {"name", "purpose", "owner"}
