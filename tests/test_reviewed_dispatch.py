"""The runner receives the reviewed plan, not whatever later occupies the same path."""
import pytest

from netcode.bootstrap import init_workspace
from netcode.jobs import JobRunner
from netcode.orchestrator import create_desired_state_intent
from netcode.paths import WorkspacePaths
from netcode.store import PlatformStore
from netcode.yamlio import read_yaml, write_yaml


def staged(tmp_path, monkeypatch, *, custom=False):
    from netcode.runner_hub import poll_for_job, sign_result, submit_job_result
    monkeypatch.setenv("NETCODE_EXECUTION", "runner")
    paths = WorkspacePaths(tmp_path)
    init_workspace(paths)
    db = PlatformStore(paths)
    device = "edge-a"
    runner = db.create_runner("test", "shared", "fixture", "fixture")
    entry = dict(id=device, hostname=device, host="192.0.2.1", platform="arista_eos",
                 port=22, site="west", aliases=[])
    db.sync_runner_devices(runner, [entry], revision="r1")
    values = {"config_lines": "interface Loopback0\n   description REVIEWED",
              "rollback_lines": "interface Loopback0\n   no description",
              "verify_contains": "description REVIEWED"} if custom else {"vlan_id": 310, "name": "Phones"}
    path = create_desired_state_intent(paths, "custom_config" if custom else "add_vlan",
                                       "west", device, "author", values)
    change = db.create_change(path, device)
    db.update_change(change.id, "validated", {}, workflow_state="validated")
    jobs = JobRunner(paths, db)
    def send(action):
        return jobs.run_lab_action(path, action, device, change.id)
    def finish(action, state):
        job = send(action)["job"]
        claimed = poll_for_job(db, runner, wait_seconds=0)
        assert claimed and claimed.id == job["id"]
        result = {"status": "pass", "action": action, "evidence": {"rollback_state": {"fixture": True}}}
        receipt = submit_job_result(db, runner, claimed.id, result, sign_result("fixture", result), claimed.lease_token)
        assert receipt["ok"]
        if state == "approved":
            assert receipt["workflow_state"] == "dry_run_passed"
            db.record_workflow_event(change.id, "approve", "dry_run_passed", state, "simulated approval", {})
        else:
            assert receipt["workflow_state"] == state
    finish("dry-run", "approved")
    return db, runner, entry, path, send, finish


@pytest.mark.parametrize("field", ["vlan", "rollback_lines", "config_lines", "verify_contains", "address", "runner", "mapping"])
def test_not_the_dry_run(tmp_path, monkeypatch, field):
    db, runner, entry, path, send, _ = staged(tmp_path, monkeypatch, custom=field.endswith(("lines", "contains")))
    if field == "address":
        db.sync_runner_devices(runner, [dict(entry, host="192.0.2.2")], revision="r2")
    elif field == "runner":
        resolve = db.resolve_device
        monkeypatch.setattr(db, "resolve_device", lambda *a: dict(resolve(*a), runner_id="another"))
    else:
        data = read_yaml(path)
        if field == "vlan":
            data["vlan"]["name"] = "Other"
        elif field == "mapping":
            data["targets"]["device_ids"] = ["edge-b"]
        else:
            data["custom"][field] = "description CHANGED"
        write_yaml(path, data)
    with pytest.raises(ValueError, match="reviewed"):
        send("apply")
    assert [j.action for j in db.list_jobs()] == ["lab_dry-run"]


def test_rollback_cannot_execute_a_substituted_plan(tmp_path, monkeypatch):
    db, _, _, path, send, finish = staged(tmp_path, monkeypatch, custom=True)
    finish("apply", "rollback_available")
    data = read_yaml(path)
    data["custom"]["rollback_lines"] = "description CHANGED"
    write_yaml(path, data)
    with pytest.raises(ValueError, match="reviewed"):
        send("rollback")
    assert len(db.list_jobs()) == 2


def test_unchanged_plan_can_dispatch_and_rollback(tmp_path, monkeypatch):
    db, runner, _, _, send, finish = staged(tmp_path, monkeypatch, custom=True)
    finish("apply", "rollback_available")
    assert send("rollback")["queued"]
    assert {j.target_runner_id for j in db.list_jobs()} == {runner.id}


def test_unrelated_jobs_cannot_displace_proof(tmp_path, monkeypatch):
    db, _, _, _, send, _ = staged(tmp_path, monkeypatch, custom=True)
    other = db.create_change(tmp_path / "unrelated.yaml", "b")
    for _ in range(501):
        db.create_job(other.id, "read_verify")
    assert len(db.list_jobs(limit=500)) == 500
    assert send("apply")["queued"]


def test_state_alone_does_not_authorize_a_runner_write(tmp_path, monkeypatch):
    monkeypatch.setenv("NETCODE_EXECUTION", "runner")
    paths = WorkspacePaths(tmp_path)
    init_workspace(paths)
    db = PlatformStore(paths)
    path = create_desired_state_intent(paths, "add_vlan", "store-1842", "v2-store1", "author", {})
    change = db.create_change(path, "v2-store1")
    db.update_change(change.id, "completed", {}, workflow_state="approved")
    with pytest.raises(ValueError, match="reviewed"):
        JobRunner(paths, db).run_lab_action(path, "apply", "v2-store1", change.id)
    assert not db.list_jobs()


@pytest.mark.parametrize("difference", ["host", "port", "platform", "rendered", "valid"])
def test_connector_checks_local_target_before_io(tmp_path, monkeypatch, difference):
    from netcode import runner_agent, lab
    from types import SimpleNamespace

    db, _, entry, _, send, _ = staged(tmp_path, monkeypatch, custom=True)
    job = db.get_job(send("apply")["job"]["id"])
    inventory = tmp_path / "private.yaml"
    if difference == "rendered":
        job.payload["rendered_config"] += "   description NOT-REVIEWED\n"
    if difference in {"host", "port", "platform"}:
        entry[difference] = {"host": "192.0.2.200", "port": 2121, "platform": "cisco_ios"}[difference]
    write_yaml(inventory, {"devices": [entry]})
    monkeypatch.setattr(runner_agent, "INVENTORY_FILE", inventory)
    monkeypatch.setattr(runner_agent, "POLICY_FILE", tmp_path / "offline.yaml")
    def simulated(*args, **kwargs):
        assert difference == "valid", "unreviewed operation reached the transport"
        return SimpleNamespace(status="pass")
    monkeypatch.setattr(lab, "run_lab_action_for_device", simulated)
    result = runner_agent._execute_job_inner({"action": job.action, "payload": job.payload})
    assert result["status"] == ("pass" if difference == "valid" else "fail")


def test_verify_cannot_reinterpret_the_applied_change(tmp_path, monkeypatch):
    from netcode import api
    from fastapi.testclient import TestClient

    monkeypatch.chdir(tmp_path)
    db, _, device, path, _, finish = staged(tmp_path, monkeypatch, custom=True)
    finish("apply", "rollback_available")
    applied = db.list_jobs()[0]
    data = read_yaml(path)
    data["custom"]["verify_contains"] = "CHANGED"
    write_yaml(path, data)
    monkeypatch.setattr(api, "_runner_read", lambda *a, **k: pytest.fail("substituted verification queued"))
    response = TestClient(api.app).post("/api/verify/intent", json={
        "change_id": applied.change_id, "intent_path": str(path), "device_id": device["id"],
    })
    assert response.status_code == 409
    assert db.get_change(applied.change_id).workflow_state == "rollback_available"


def test_fleet_verifies_on_the_executing_connector_only(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from netcode import fleet, lab, runner_agent, runner_hub

    db, runner, device, path, _, finish = staged(tmp_path, monkeypatch)
    finish("apply", "rollback_available")
    applied = db.list_jobs()[0]
    wrong = db.create_runner("another", runner.pool, "unique", "fixture")
    inventory = tmp_path / "different.yaml"
    write_yaml(inventory, {"devices": [dict(device, host="192.0.2.89")]})
    monkeypatch.setattr(runner_agent, "INVENTORY_FILE", inventory)
    monkeypatch.setattr(fleet, "READ_WAIT_SECONDS", 4)
    monkeypatch.setattr(lab.AristaEOSLabAdapter, "connect", lambda self: pytest.fail("wrong device"))
    with ThreadPoolExecutor(max_workers=1) as workers:
        read = workers.submit(fleet._read_and_wait, db, runner.org_id, "verify",
                              {"intent_yaml": path.read_text(), "device_id": device["id"]},
                              change_id=applied.change_id, device_id=device["id"])
        job = runner_hub.poll_for_job(db, runner, wait_seconds=2)
        assert job and job.action == "read_verify"
        assert job.target_runner_id == runner.id and job.target_runner_id != wrong.id
        assert job.payload["applied_device"] == applied.payload["device"]
        reply = runner_agent._execute_read_inner("verify", job.payload)
        assert reply["ok"] is False and "applied device" in reply["error"]
        assert runner_hub.submit_job_result(db,runner,job.id,reply,runner_hub.sign_result("fixture",reply),job.lease_token)["ok"]
        assert not read.result(timeout=5)["ok"]
