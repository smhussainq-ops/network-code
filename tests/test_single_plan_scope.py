"""A plan for a single device must not change scope when saved or dispatched."""
from pathlib import Path

import pytest

from netcode.bootstrap import init_workspace
from netcode.inventory import Inventory
from netcode.jobs import JobRunner
from netcode.models import load_intent
from netcode.orchestrator import create_add_vlan_intent, create_desired_state_intent
from netcode.paths import WorkspacePaths
from netcode.store import PlatformStore
from netcode.yamlio import write_yaml


def workspace(tmp_path):
    paths = WorkspacePaths(tmp_path)
    init_workspace(paths)
    inventory = paths.inventories / "same-site.yaml"
    write_yaml(inventory, {"devices": [
        {"id": "sw-a", "host": "192.0.2.1", "site": "campus", "groups": ["access-switches", "branch"]},
        {"id": "sw-b", "host": "192.0.2.2", "site": "campus", "groups": ["access-switches", "branch"]},
    ]})
    return paths, Inventory(inventory)


@pytest.mark.parametrize("builder", ["wizard", "desired", "fleet-member"])
def test_single_change_resolves_only_the_selected_device(tmp_path: Path, builder: str):
    paths, inventory = workspace(tmp_path)
    if builder == "wizard":
        path = create_add_vlan_intent(paths, "campus", "sw-a", 231, "Voice", "10.72.0.0/24", "voice", False, "tester")
    else:
        values = {"vlan_id": 231, "name": "Voice", "subnet": "10.72.0.0/24"}
        if builder == "fleet-member":
            values["device_group"] = "branch"
        path = create_desired_state_intent(paths, "add_vlan", "campus", "sw-a", "tester", values)
    intent = load_intent(path)
    assert [d.id for d in inventory.resolve_targets(intent.targets, site=intent.site)] == ["sw-a"]


def test_wizard_does_not_replace_a_prior_plan_for_the_same_vlan(tmp_path):
    paths, _ = workspace(tmp_path)
    one = create_add_vlan_intent(paths, "campus", "sw-a", 231, "Voice", "10.72.0.0/24", "voice", False, "tester")
    two = create_add_vlan_intent(paths, "campus", "sw-b", 231, "Voice", "10.72.0.0/24", "voice", False, "tester")
    assert one != two
    assert load_intent(one).targets.device_ids == ["sw-a"]
    assert load_intent(two).targets.device_ids == ["sw-b"]


@pytest.mark.parametrize("mismatch", ["device", "path"])
def test_dry_run_cannot_use_a_different_plan_or_device(tmp_path, monkeypatch, mismatch):
    monkeypatch.setenv("NETCODE_EXECUTION", "runner")
    paths, _ = workspace(tmp_path)
    db = PlatformStore(paths)
    intent = create_desired_state_intent(paths, "add_vlan", "store-1842", "v2-store1", "tester", {})
    change = db.create_change(intent, "v2-store1")
    db.update_change(change.id, "validated", {}, workflow_state="validated")
    if mismatch == "path":
        intent = create_desired_state_intent(paths, "add_vlan", "store-1842", "v2-store1", "tester", {"vlan_id": 233})
    device = "v2-store2" if mismatch == "device" else "v2-store1"
    with pytest.raises(ValueError, match="reviewed change"):
        JobRunner(paths).run_lab_action(intent, "dry-run", device, change.id)
    assert not db.list_jobs()


@pytest.mark.parametrize("mismatch", ["device", "path", "tenant"])
def test_verification_rejects_mismatched_change_before_device_read(tmp_path, monkeypatch, mismatch):
    from fastapi.testclient import TestClient
    from netcode import api

    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NETCODE_EXECUTION", "runner")
    paths, _ = workspace(tmp_path)
    db = PlatformStore(paths)
    intent = create_desired_state_intent(paths, "add_vlan", "store-1842", "v2-store1", "tester", {})
    change = db.create_change(intent, "v2-store1", org_id="other" if mismatch == "tenant" else "org_default")
    monkeypatch.setattr(api, "_runner_read", lambda *a, **k: pytest.fail("wrong change sent to runner"))
    response = TestClient(api.app).post("/api/verify/intent", json={
        "change_id": change.id,
        "intent_path": str(tmp_path / "different.yaml") if mismatch == "path" else str(intent),
        "device_id": "v2-store2" if mismatch == "device" else "v2-store1",
    })
    assert response.status_code == 409
    assert db.get_change(change.id).workflow_state == "draft"
    assert not db.list_jobs()
