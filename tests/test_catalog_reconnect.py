"""Prove reconnect never needs to rebuild an unchanged catalog."""
import pytest

from netcode.paths import WorkspacePaths
from netcode.runner_hub import enroll_runner, mint_join_token
from netcode.store import PlatformStore


@pytest.fixture
def populated(tmp_path):
    store = PlatformStore(WorkspacePaths(tmp_path))
    enrolled = enroll_runner(store, mint_join_token(store, "local")["join_token"], "first")
    runner = store.get_runner(enrolled["runner_id"])
    device = dict(id="router-a", hostname="a", platform="arista_eos", host="192.0.2.5",
                  aliases=["gw"], groups=["lab"], location={"building": "east"})
    store.sync_runner_devices(runner, [device], revision="initial")
    with store._connect() as db:
        for table in ("device_catalog", "device_aliases"):
            db.execute(f"CREATE TRIGGER retain_{table} BEFORE DELETE ON {table} "
                       "BEGIN SELECT RAISE(ABORT, 'unexpected catalog replacement'); END")
    return store, store.get_runner(runner.id), device


def test_unchanged_catalog_reconnect(populated):
    store, runner, device = populated
    result = store.sync_runner_devices(runner, [device], revision="initial", preserve_existing=True)
    assert result == {"revision": "initial", "device_count": 1, "conflicts": []}
    assert store.resolve_device(runner.org_id, "gw")["runner_id"] == runner.id


@pytest.mark.parametrize("change", [
    {"aliases": ["other"]}, {"host": "192.0.2.6"}, {"groups": []},
    {"location": {"building": "west"}}, {"role": "access"}, {"platform": "cisco_ios"},
])
def test_matching_revision_alone_is_not_equivalence(populated, change):
    store, runner, device = populated
    with pytest.raises(ValueError, match="preservation"):
        store.sync_runner_devices(runner, [dict(device, **change)], revision="initial", preserve_existing=True)
    assert store.resolve_device(runner.org_id, "gw")["host"] == device["host"]


def test_extra_record_is_retained(populated):
    store, runner, _ = populated
    with pytest.raises(ValueError, match="preservation"):
        store.sync_runner_devices(runner, [], revision="initial", preserve_existing=True)
    assert store.resolve_device(runner.org_id, "gw")


def test_sync_endpoint_retains_original_on_mismatch(populated, monkeypatch):
    from netcode import api

    store, runner, device = populated
    monkeypatch.setattr(api, "paths", lambda: store.paths)
    monkeypatch.setattr(api, "_require_runner", lambda *args: runner)
    monkeypatch.setenv("NETCODE_PRESERVE_RECONNECT_CATALOG", "1")
    req = api.RunnerInventorySyncRequest(revision="initial", devices=[device])
    assert api.api_runner_inventory_sync(req)["device_count"] == 1
    for changed in ({"replace": False}, {"revision": "other"}, {"devices": [device, device]},
                    {"devices": [dict(device, platform="other")]}):
        with pytest.raises(api.HTTPException) as rejected:
            api.api_runner_inventory_sync(req.model_copy(update=changed))
        assert rejected.value.status_code == 409
    assert store.resolve_device(runner.org_id, "gw")["platform"] == device["platform"]
