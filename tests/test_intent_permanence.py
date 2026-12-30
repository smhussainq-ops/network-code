"""Netcode intent is a second decision, not a side effect of approval."""
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from netcode import api, fleet
from netcode.network_model import NetworkModelError
from netcode.network_model_lifecycle import (
    activate_verified_revision, approve_with_git, create_candidate_for_change_set,
    rollback_change_candidates,
)
from netcode.network_model_store import NetworkModelRepository
from netcode.store import PlatformStore
from netcode.yamlio import write_yaml
from test_network_model_lifecycle import _setup, _baseline

ORG, ENV, BEFORE, AFTER = "org_default", "pilot-a", "baseline-001", "after"
SCOPE = dict(org_id=ORG, environment_id=ENV)
REVIEW = {"approved_by": "reviewer", "operator_ack": True}


def scenario(tmp_path, monkeypatch, *, group=False):
    p, store, repo = _setup(tmp_path)
    monkeypatch.chdir(tmp_path)
    repo.create_revision(_baseline(), created_by="engineer")
    approve_with_git(repo, **SCOPE, revision_id=BEFORE, approved_by="owner", git_root=p.git_workspace)
    activate_verified_revision(repo, store, **SCOPE, revision_id=BEFORE, actor="owner",
                               git_root=p.git_workspace, initial_baseline=True)
    devices = ["west", "east"] if group else ["west"]
    rollout = None
    if group:
        # Safety: a canary and an independent second wave exercise partial success.
        rollout = store.create_rollout(description="pilot", change_type="interface_config", values={},
                                       canary_size=1, batch_size=1, requested_by="engineer")["id"]
    ids = []
    for wave, device in enumerate(devices):
        path = p.intents / (device + ".yaml")
        intent = {"change_type": "interface_config", "site": device,
                  "targets": {"device_ids": [device]},
                  "interface": {"name": "Ethernet1", "enabled": True, "apply_scope": "admin_state"}}
        write_yaml(path, intent)
        change = store.create_change(path, device, requested_by="engineer")
        ids.append(change.id)
        if rollout:
            store.add_rollout_target(rollout, device, wave, change.id, str(path))
        store.update_change(change.id, "validated", {}, workflow_state="dry_run_passed")
    create_candidate_for_change_set(repo, store, **SCOPE, revision_id=AFTER, parent_revision_id=BEFORE,
                                    change_ids=ids, device_ids=devices, intent=intent, created_by="engineer")
    base = "/api/fleet/rollouts/" + rollout if rollout else "/api/change/" + next(iter(ids))
    return p, store, repo, ids, base, TestClient(api.app)


def permanent(client, base):
    review = client.get(base + ("/record" if "/change/" in base else "")).json()["intent_review"]
    assert review["revision_id"] == AFTER and review["parent_revision_id"] == BEFORE
    return dict(REVIEW, permanence="permanent", expected_model_digest=review["digest"])


def action(store, cid, name):
    change = store.get_change(cid)
    state = "rolled_back" if name == "rollback" else "rollback_available"
    result = {"action": name, "status": "pass", "device_id": change.device_id,
              "evidence": {"verification": {"checked": True}}}
    job = store.create_job(cid, "lab_" + name)
    store.update_job(job.id, "completed", "simulator", result)
    store.update_change(cid, "completed", result, workflow_state=state)
    store.record_workflow_event(cid, name, change.workflow_state, state, "simulator",
                                {"status": "completed", "job_id": job.id})


def verify(store, cid, ok=True):
    return api._persist_intent_verification(store, change_id=cid, verification={"ok": ok},
                                            passed=ok, actor="device-reader")


@pytest.mark.parametrize("choice", [{}, {"permanence": "temporary"}])
def test_ordinary_approval_does_not_change_intent(tmp_path, monkeypatch, choice):
    p, store, repo, (cid,), base, client = scenario(tmp_path, monkeypatch)
    assert client.post(base + "/approve", json={**REVIEW, **choice}).is_success
    action(store, cid, "apply")
    assert verify(store, cid)["ok"]
    assert repo.active_revision(ORG, ENV)["revision_id"] == BEFORE
    assert repo.get_revision(ORG, ENV, AFTER)["status"] == "proposed"
    assert not client.post(base + "/approve", json=permanent(client, base)).is_success


@pytest.mark.parametrize("bad", [None, "signature", "substitution", "wrong-plan", "missing"])
def test_connector_read_is_bound_to_apply(tmp_path, monkeypatch, bad):
    from netcode.runner_hub import sign_result, submit_job_result
    from test_job_leases import _runner
    p, store, repo, (cid,), base, client = scenario(tmp_path, monkeypatch)
    assert client.post(base + "/approve", json=permanent(client, base)).is_success
    runner = _runner(store)
    plan = Path(store.get_change(cid).intent_path).read_text()

    def submit(result):
        job = store.claim_next_job(ORG, runner.pool, runner.id)
        assert job
        signed = sign_result(store.runner_hmac_secret(runner.id), result)
        assert submit_job_result(store, runner, job.id, result, signed, job.lease_token)["ok"]
        return job

    store.queue_job(cid, "lab_apply", runner.pool, {"device": {"id": "west"}, "intent_yaml": plan})
    submit({"status": "pass", "action": "apply", "device_id": "west"})
    store.create_read_job(ORG, runner.pool, "verify",
                          {"intent_yaml": "changed" if bad == "wrong-plan" else plan,
                           "device_id": "west", "present": True}, change_id=cid)
    job = submit({"ok": True, "device_id": "west"})
    if bad == "signature":
        store.record_job_signature(job.id, "invalid")
    receipt = {"ok": True, "read_job_id": job.id}
    if bad == "substitution":
        receipt["read_job_id"] = store.get_change(cid).last_job_id
    if bad == "missing":
        receipt.pop("read_job_id")
    result = api._persist_intent_verification(store, change_id=cid, verification=receipt, passed=True)
    assert result["ok"] is (bad is None)
    assert repo.active_revision(ORG, ENV)["revision_id"] == (BEFORE if bad else AFTER)


def test_changed_file_before_review_cannot_rebind_old_proposal(tmp_path, monkeypatch):
    p, store, repo, (cid,), base, client = scenario(tmp_path, monkeypatch)
    path = Path(store.get_change(cid).intent_path)
    path.write_text(path.read_text().replace("Ethernet1", "Ethernet2"))
    review = client.get(base + "/record").json()["intent_review"]
    assert not review.get("digest") and review["unavailable"]
    assert repo.active_revision(ORG, ENV)["revision_id"] == BEFORE


def test_permanent_is_exact_replayable_and_reversible(tmp_path, monkeypatch):
    p, store, repo, (cid,), base, client = scenario(tmp_path, monkeypatch)
    body = permanent(client, base)
    for bad in ({"permanence": "permanent"}, dict(body, expected_model_digest="wrong")):
        assert not client.post(base + "/approve", json={**REVIEW, **bad}).is_success
    assert client.post(base + "/approve", json=body).is_success
    assert client.post(base + "/approve", json=body).is_success
    assert not client.post(base + "/approve", json=REVIEW).is_success
    action(store, cid, "apply")
    assert verify(store, cid, False)["ok"]
    assert repo.active_revision(ORG, ENV)["revision_id"] == BEFORE
    assert verify(PlatformStore(p), cid)["ok"]
    assert verify(PlatformStore(p), cid)["ok"]
    assert repo.active_revision(ORG, ENV)["revision_id"] == AFTER
    proof, = [r["metadata"] for r in repo.list_links(ORG, ENV, AFTER) if r["link_type"] == "git_verification"]
    assert proof["permanence"]["reviewer"] == "reviewer"
    assert proof["permanence"]["reviewed_at"] and proof["permanence"]["digest"] == body["expected_model_digest"]
    store.update_change(cid, "completed", {}, workflow_state="rolled_back")
    with pytest.raises(NetworkModelError):
        rollback_change_candidates(repo, store, org_id=ORG, change_id=cid, actor="ops", git_root=p.git_workspace)
    assert repo.active_revision(ORG, ENV)["revision_id"] == AFTER
    action(store, cid, "rollback")
    for connection in (store, PlatformStore(p)):
        rollback_change_candidates(NetworkModelRepository(connection), connection, org_id=ORG,
                                   change_id=cid, actor="ops", git_root=p.git_workspace)
    assert repo.active_revision(ORG, ENV)["revision_id"] == BEFORE


@pytest.mark.parametrize("stage", ["before", "after"])
def test_restart_never_reexecutes_device_work(tmp_path, monkeypatch, stage):
    from netcode import network_model_lifecycle as lifecycle
    p, store, repo, (cid,), base, client = scenario(tmp_path, monkeypatch)
    assert client.post(base + "/approve", json=permanent(client, base)).is_success
    action(store, cid, "apply")
    original = NetworkModelRepository.activate_revision

    def interrupted(*args, **kwargs):
        if stage == "after":
            original(*args, **kwargs)
        raise ConnectionError("lost reply")

    with monkeypatch.context() as patch:
        patch.setattr(NetworkModelRepository, "activate_revision", interrupted)
        with pytest.raises(ConnectionError):
            verify(store, cid)
    lifecycle.reconcile_intent(PlatformStore(p))
    lifecycle.reconcile_intent(PlatformStore(p))
    assert repo.active_revision(ORG, ENV)["revision_id"] == AFTER
    apply, = [e for e in store.list_workflow_events(cid) if e.action == "apply"]
    receipt, = [e for e in repo.list_links(ORG, ENV, AFTER) if e["link_type"] == "git_verification"]
    assert receipt["metadata"]["permanence"]["receipts"][cid]["event_id"] == apply.id


@pytest.mark.parametrize("stage", ["before", "after", "quarantine", "conflict", "wrong-target", "unapplied",
                                   "receipt", "unverified", "foreign"])
def test_mismatch_is_never_intent(tmp_path, monkeypatch, stage):
    p, store, repo, (cid,), base, client = scenario(tmp_path, monkeypatch)
    body = permanent(client, base)
    path = Path(store.get_change(cid).intent_path)
    if stage == "before":
        path.write_text("changed")
        assert not client.post(base + "/approve", json=body).is_success
        return
    assert client.post(base + "/approve", json=body).is_success
    if stage != "unapplied":
        action(store, cid, "apply")
    if stage == "wrong-target":
        response = client.post("/api/verify/intent", json=dict(change_id=cid, intent_path=str(path), device_id="elsewhere"))
        assert not response.is_success
    else:
        if stage == "after":
            path.write_text("changed")
        if stage == "quarantine":
            repo.record_conflict(**SCOPE, conflict_id="identity", domain="topology", subject_id="west",
                                 severity="high", details={"quarantined": True})
        if stage == "conflict":
            repo.record_conflict(**SCOPE, conflict_id="revision", domain="routing", subject_id="alias",
                                 severity="high", details={"revision_id": AFTER})
        if stage == "foreign":
            with store._connect() as conn:
                conn.execute("UPDATE changes SET org_id = ? WHERE id = ?", ("another", cid))
        if stage == "receipt":
            store.update_job(store.get_change(cid).last_job_id, "failed", "stale")
        if stage == "unverified":
            verdict = api._persist_intent_verification(store, change_id=cid, passed=True,
                                                       verification={"ok": True, "quarantined": True})
        else:
            verdict = verify(store, cid)
        assert not verdict["ok"]
    assert repo.active_revision(ORG, ENV)["revision_id"] == BEFORE


@pytest.mark.parametrize("mode", ["temporary", "unspecified", "permanent", "failed", "mutated", "lost-reply"])
def test_fleet_all_targets_or_none(tmp_path, monkeypatch, mode):
    p, store, repo, ids, base, client = scenario(tmp_path, monkeypatch, group=True)
    rid = base.rsplit("/", maxsplit=1).pop()  # Resource: only the last URL component is needed.
    body = REVIEW if mode == "unspecified" else (dict(REVIEW, permanence=mode) if mode == "temporary"
                                                else permanent(client, base))
    assert client.post(base + "/approve", json=body).is_success
    assert client.post(base + "/approve", json=body).is_success
    if mode == "mutated":
        Path(store.get_change(next(iter(ids))).intent_path).write_text("another plan")
        with pytest.raises(ValueError):
            fleet.start_rollout(p, rid)
        return
    store.update_rollout(rid, status="running")

    def simulate(p, db, path, operation, device, cid):
        if operation == "apply":
            action(db, cid, operation)
        return True, "simulator"

    def read(db, org, operation, payload, **kw):
        assert repo.active_revision(ORG, ENV)["revision_id"] == BEFORE
        return {"ok": not (mode == "failed" and payload["device_id"] == "east"), "device_id": payload["device_id"]}

    monkeypatch.setattr(fleet, "_lab_action_and_wait", simulate)
    monkeypatch.setattr(fleet, "_read_and_wait", read)
    monkeypatch.setattr(fleet, "execution_mode", lambda: "runner")
    if mode == "lost-reply":
        from netcode.network_model_lifecycle import reconcile_intent
        complete = fleet.activate_change_candidates

        def lost(*args, **kwargs):
            complete(*args, **kwargs)
            raise ConnectionError("commit reply lost")

        with monkeypatch.context() as patch:
            patch.setattr(fleet, "activate_change_candidates", lost)
            fleet._run_rollout_safe(p, rid)
        reconcile_intent(PlatformStore(p))
        assert store.get_rollout(rid)["status"] == "completed"
        assert repo.active_revision(ORG, ENV)["revision_id"] == AFTER
        return
    fleet._run_rollout(p, rid)
    assert repo.active_revision(ORG, ENV)["revision_id"] == (AFTER if mode == "permanent" else BEFORE)
    if mode == "permanent":
        sites = repo.active_revision(ORG, ENV)["model"]["sites"]
        for device in ("west", "east"):
            assert set(sites[device]["devices"]) == {device}
        for cid, expected in zip(ids, (AFTER, BEFORE), strict=True):
            action(store, cid, "rollback")
            rollback_change_candidates(repo, store, org_id=ORG, change_id=cid, actor="ops", git_root=p.git_workspace)
            assert repo.active_revision(ORG, ENV)["revision_id"] == expected
