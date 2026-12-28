"""Offline, disposable evidence only. A synthetic actor is not a C4 human sign-off."""
from concurrent.futures import ThreadPoolExecutor
import json
from dataclasses import replace
from pathlib import Path
from threading import Event
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from netcode import api
from netcode import runner_agent
from netcode.bootstrap import init_workspace
from netcode.lab import AristaEOSLabAdapter, LabResult, _capture_custom_config_state
from netcode.paths import WorkspacePaths
from netcode.runner_hub import sign_result, submit_job_result
from netcode.store import DEFAULT_ORG_ID, PlatformStore, record_to_dict
from netcode.ui_config import configured_inventory_path
from netcode.yamlio import read_yaml, write_yaml
from test_job_leases import _runner
from test_rca_remediation_bridge import _confirmed_proposal


def finish(case, action):
    job = case.store.claim_next_job(DEFAULT_ORG_ID, case.runner.pool, case.runner.id)
    assert job and job.action == "lab_" + action
    device = SimpleNamespace(**job.payload["device"])
    result = dict(status="pass", action=action, device_id=device.id,
                  evidence={"review_job_id": job.id, "diff": "candidate against starting state",
                            "rollback_state": _capture_custom_config_state(device, case.before)})
    response = submit_job_result(case.store, case.runner, job.id, result,
                                 sign_result(case.store.runner_hmac_secret(case.runner.id), result),
                                 job.lease_token)
    assert response["ok"]
    return job


@pytest.fixture
def draft(tmp_path, monkeypatch):
    workspace = WorkspacePaths(tmp_path)
    init_workspace(workspace)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("NETCODE_EXECUTION", "runner")
    client = TestClient(api.app)
    store = PlatformStore(workspace)
    runner = _runner(store)
    monkeypatch.setenv("NETCODE_RUNNER_POOL", runner.pool)
    proposal = _confirmed_proposal({
        "source": "rez", "incident_id": "offline-incident",
        "target_device": "v2-store1", "suggested_pack": "custom_config",
        "rationale": "Synthetic candidate for review.",
        "verification_checks": ["Confirm the proposed VLAN is present."],
        "proposed_intent": {
            "site": "store-1842", "config_lines": "vlan 992\n   name REVIEWED\n",
            "rollback_lines": "no vlan 992\n", "verify_contains": "vlan 992",
        },
    })
    created = client.post("/api/changes/from-rca", json=proposal)
    assert created.status_code == 200
    body = created.json()
    assert body["draft_only"] and body["human_approval_required"]
    args = dict(change_id=body["change_id"], device_id=proposal["target_device"],
                intent_path=body["intent_path"])
    return SimpleNamespace(client=client, store=store, runner=runner, args=args,
                           base="/api/change/" + body["change_id"], before="hostname simulated")


def dry_run(case):
    response = case.client.post("/api/lab/dry-run", json=case.args)
    assert response.status_code == 200 and response.json()["queued"]
    return finish(case, "dry-run")


def review(case):
    record = case.client.get(case.base + "/record")
    assert record.status_code == 200
    return record.json()


def submit(case, digest=None):
    body = {"approved_by": "offline-test-reviewer", "operator_ack": True}
    if digest is not None:
        body["expected_intent_digest"] = digest
    return case.client.post(case.base + "/approve", json=body)


@pytest.mark.parametrize("digest", [None, "", "wrong", "f" * 64])
def test_missing_or_unmatched_receipt_is_not_approval(draft, digest):
    dry_run(draft)
    assert submit(draft, digest).status_code in {409, 422}
    assert draft.store.get_change(draft.args["change_id"]).workflow_state == "dry_run_passed"
    assert not any(e.action == "approve" for e in draft.store.list_workflow_events(draft.args["change_id"]))


def test_fresh_dry_run_supersedes_review_even_for_identical_cli(draft):
    dry_run(draft)
    first = review(draft)
    dry_run(draft)
    second = review(draft)
    assert first["review_digest"] != second["review_digest"]
    assert submit(draft, first["review_digest"]).status_code == 409
    assert submit(draft, second["review_digest"]).status_code == 200


@pytest.mark.parametrize("field", ["config_lines", "rollback_lines", "verify_contains"])
@pytest.mark.parametrize("stage", ["before_approval", "after_approval"])
def test_mutation_never_becomes_reviewed(draft, field, stage):
    dry_run(draft)
    digest = review(draft)["review_digest"]
    if stage == "after_approval":
        assert submit(draft, digest).status_code == 200
    path = Path(draft.args["intent_path"])
    changed = read_yaml(path)
    changed["custom"][field] = changed["custom"][field].replace("992", "993")
    write_yaml(path, changed)
    if stage == "before_approval":
        assert not review(draft).get("review_digest")
        assert submit(draft, digest).status_code == 409
    else:
        assert draft.client.post("/api/lab/apply", json=draft.args).status_code in {400, 409}
    assert not any(job.action == "lab_apply" for job in draft.store.list_jobs())


@pytest.fixture
def device(draft, monkeypatch, tmp_path):
    """Keep the real connector, policy check, adapter and verification. Fake only EOS I/O."""
    box = SimpleNamespace(config=draft.before, commands=[], reads=[], mismatch=False, missing_read=False)
    monkeypatch.setattr(runner_agent, "INVENTORY_FILE", configured_inventory_path(WorkspacePaths(tmp_path)))
    monkeypatch.setattr(runner_agent, "POLICY_FILE", tmp_path / "sim-policy.yaml")
    monkeypatch.setattr(AristaEOSLabAdapter, "connect", lambda self: None)
    monkeypatch.setattr(AristaEOSLabAdapter, "disconnect", lambda self: None)

    def show(self, command):
        assert command == "show running-config"
        box.reads.append(box.config)
        if self.operation == "verify" and box.missing_read:
            return draft.before
        return draft.before if box.mismatch and self.operation == "apply" else box.config

    def session(self, config, action):
        box.commands.append((action, config))
        if action == "apply":
            box.config += "\n" + config.strip()
        elif action == "rollback":
            assert config.strip() == "no vlan 992"
            box.config = box.config.split("\nvlan 992")[0]
        return LabResult("pass", action, self.device.id, "simulated session")

    monkeypatch.setattr(AristaEOSLabAdapter, "show", show)
    monkeypatch.setattr(AristaEOSLabAdapter, "config_session", session)
    return box


def simulate(case, action, status="pass"):
    job = case.store.claim_next_job(DEFAULT_ORG_ID, case.runner.pool, case.runner.id)
    assert job and job.action == "lab_" + action
    result = runner_agent._execute_job_inner(record_to_dict(job))
    assert result["status"] == status, result.get("message")
    response = submit_job_result(case.store, case.runner, job.id, result,
                                 sign_result(case.store.runner_hmac_secret(case.runner.id), result),
                                 job.lease_token)
    assert response["ok"]
    return job


def approved_fixture(case):
    assert case.client.post("/api/lab/dry-run", json=case.args).json()["queued"]
    dry = simulate(case, "dry-run")
    record = review(case)
    assert record["review_required"] and record["review_checks"]
    assert record["lab_proof"]["job_id"] == dry.id
    digest = record["review_digest"]
    assert digest and submit(case, digest).status_code == 200
    approval, = [event for event in case.store.list_workflow_events(dry.change_id) if event.action == "approve"]
    assert approval.evidence["review_digest"] == digest
    assert approval.evidence["dry_run_job_id"] == dry.id
    return record


def test_reviewed_revision_round_trip_and_concurrent_duplicate(draft, device):
    record = approved_fixture(draft)
    assert device.config == draft.before
    assert submit(draft, record["review_digest"]).status_code != 200
    assert draft.client.post("/api/lab/apply", json={**draft.args, "device_id": "other"}).status_code != 200

    def apply():
        result = draft.client.post("/api/lab/apply", json=draft.args)
        return result.status_code == 200 and bool(result.json().get("queued"))

    with ThreadPoolExecutor(max_workers=2) as workers:
        assert sum(workers.map(lambda _: apply(), range(2))) == 1
    applied = simulate(draft, "apply")
    assert applied.target_runner_id == draft.runner.id
    assert applied.payload["review_digest"] == record["review_digest"]
    assert device.commands == [("dry-run", record["plan"]["commands"]), ("apply", record["plan"]["commands"])]
    assert device.config.splitlines() == [draft.before, "vlan 992", "   name REVIEWED"]
    assert device.reads[-1] == device.config
    assert not apply()
    assert draft.client.post("/api/lab/rollback", json=draft.args).json()["queued"]
    undo = simulate(draft, "rollback")
    assert undo.payload["review_digest"] == applied.payload["review_digest"]
    assert device.commands[-1] == ("rollback", record["plan"]["rollback"]["commands"])
    assert device.reads[-1] == device.config == draft.before
    assert draft.store.get_change(undo.change_id).workflow_state == "rolled_back"
    assert not draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)


def test_invalidated_preimage_causes_no_write(draft, device):
    approved_fixture(draft)
    device.config += "\ninterface Ethernet9"
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    simulate(draft, "apply", "fail")
    assert [action for action, _ in device.commands] == ["dry-run"]


def test_enqueue_rechecks_operation_and_proof(draft, device, monkeypatch):
    approved_fixture(draft)
    original = PlatformStore.queue_job

    def substitute(self, change_id, action, pool, payload, **kwargs):
        return original(self, change_id, action, pool,
                        {**payload, "rendered_config": "vlan 993"}, **kwargs)

    monkeypatch.setattr(PlatformStore, "queue_job", substitute)
    assert draft.client.post("/api/lab/apply", json=draft.args).status_code in {400, 409}
    assert not any(job.action == "lab_apply" for job in draft.store.list_jobs())


def test_changed_queued_bytes_never_reach_connector(draft, device):
    approved_fixture(draft)
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    job, = [job for job in draft.store.list_jobs() if job.action == "lab_apply"]
    changed = {**job.payload, "intent_yaml": job.payload["intent_yaml"].replace("992", "993")}
    with draft.store._connect() as conn:
        conn.execute("UPDATE jobs SET payload_json = ? WHERE id = ?", (json.dumps(changed), job.id))
    assert draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id) is None
    assert draft.store.get_job(job.id).status == "blocked"
    assert device.config == draft.before


def test_signature_mismatch_blocks_review_and_approval(draft):
    job = dry_run(draft)
    digest = review(draft)["review_digest"]
    with draft.store._connect() as conn:
        conn.execute("UPDATE jobs SET signature = ? WHERE id = ?", ("invalid", job.id))
    assert not review(draft)["review_digest"]
    assert submit(draft, digest).status_code == 409


def test_failed_safety_check_never_produces_verified_outcome(draft, device):
    approved_fixture(draft)
    device.mismatch = True
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    applied = simulate(draft, "apply", "fail")
    assert device.config != draft.before
    assert draft.store.get_change(applied.change_id).workflow_state == "failed"
    assert not any(e.to_state == "verified" for e in draft.store.list_workflow_events(applied.change_id))
    print("C4 internal mismatch: persisted state", draft.store.get_change(applied.change_id).workflow_state,
          "exact preimage", device.config == draft.before)


def test_incomplete_signed_proof_cannot_authorize_custom_change(draft):
    assert draft.client.post("/api/lab/dry-run", json=draft.args).json()["queued"]
    job = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    result = dict(action="dry-run", status="pass", device_id=draft.args["device_id"], evidence={})
    signed = sign_result(draft.store.runner_hmac_secret(draft.runner.id), result)
    assert submit_job_result(draft.store, draft.runner, job.id, result, signed, job.lease_token)["ok"]
    assert not review(draft)["review_digest"]
    assert submit(draft).status_code == 409


@pytest.mark.parametrize("mismatch", [False, True])
def test_independent_verification_and_rollback(draft, device, monkeypatch, mismatch):
    record = approved_fixture(draft)
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    applied = simulate(draft, "apply")
    assert device.config != draft.before
    if mismatch:
        device.config = device.config.replace("992", "993")
    ready = Event()
    create = PlatformStore.create_read_job

    def signal(*args, **kwargs):
        job = create(*args, **kwargs)
        ready.set()
        return job

    monkeypatch.setattr(PlatformStore, "create_read_job", signal)
    with ThreadPoolExecutor(max_workers=1) as executor:
        pending = executor.submit(draft.client.post, "/api/verify/intent", json=draft.args)
        assert ready.wait(timeout=5)  # Safety: bound fixture synchronization, no network.
        read = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
        assert read.action == "read_verify" and read.id != applied.id
        assert read.payload["intent_yaml"] == applied.payload["intent_yaml"]
        result = runner_agent._execute_job_inner(record_to_dict(read))
        signed = sign_result(draft.store.runner_hmac_secret(draft.runner.id), result)
        assert submit_job_result(draft.store, draft.runner, read.id, result, signed, read.lease_token)["ok"]
        response = pending.result()
    assert response.status_code == 200 and response.json()["ok"] is not mismatch
    proof = draft.store.get_change(applied.change_id).result["verify_proof"]
    assert proof["review_digest"] == record["review_digest"]
    assert proof["apply_job_id"] == applied.id and proof["read_job_id"] == read.id
    assert device.reads[-1] == device.config
    events = draft.store.list_workflow_events(applied.change_id)
    assert any(event.to_state == "verified" for event in events) is not mismatch
    if mismatch:
        # A different VLAN is not part of the reviewed rollback. Never erase unrelated drift.
        assert "vlan 993" in device.config
    assert draft.client.post("/api/lab/rollback", json=draft.args).json()["queued"]
    restored = simulate(draft, "rollback")
    assert restored.payload["review_digest"] == record["review_digest"]
    assert device.reads[-1] == device.config
    assert (device.config == draft.before) is not mismatch
    print("C4 independent", applied.change_id, "apply", applied.id, "verify", read.id,
          "verified", not mismatch, "rollback", restored.id, "exact preimage", device.config == draft.before)


@pytest.mark.parametrize("action", ["ansible_apply", "ansible_rollback", "ansible_canary"])
def test_approval_is_not_authority_for_an_unrelated_operation(draft, device, action):
    approved_fixture(draft)
    with pytest.raises(ValueError):
        draft.store.queue_job(draft.args["change_id"], action, draft.runner.pool,
                              {"action": "ansible_pack", "targets": [draft.args["device_id"]]})
    assert not any(job.action == action for job in draft.store.list_jobs())


@pytest.mark.parametrize("mutation", ["intent", "target", "change", "execution"])
def test_independent_verify_is_bound_to_reviewed_apply(draft, device, monkeypatch, mutation):
    approved_fixture(draft)
    if mutation != "execution":
        assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
        simulate(draft, "apply")
    args = dict(draft.args)
    if mutation == "intent":
        path = Path(args["intent_path"])
        values = read_yaml(path)
        values["custom"]["verify_contains"] = draft.before
        write_yaml(path, values)
    elif mutation == "target":
        args["device_id"] = "other"
    elif mutation == "change":
        args["intent_path"] = str(Path(args["intent_path"]).with_name("other.yaml"))
        write_yaml(Path(args["intent_path"]), read_yaml(Path(draft.args["intent_path"])))
    attempts = []

    def capture(*args, **kwargs):
        attempts.append(True)
        return {"ok": False}

    monkeypatch.setattr(api, "_runner_read", capture)
    assert draft.client.post("/api/verify/intent", json=args).status_code == 409
    assert not attempts
    assert not any(e.to_state == "verified" for e in draft.store.list_workflow_events(args["change_id"]))


def test_connector_revision_changes_before_review(draft, device, monkeypatch):
    assert draft.client.post("/api/lab/dry-run", json=draft.args).json()["queued"]
    simulate(draft, "dry-run")
    digest = review(draft)["review_digest"]
    from netcode import jobs
    render = jobs.render_intent

    def changed(*args, **kwargs):
        rendered = render(*args, **kwargs)
        return rendered.model_copy(update={"config": rendered.config.replace("992", "993")})

    monkeypatch.setattr(jobs, "render_intent", changed)
    assert submit(draft, digest).status_code == 409
    assert not review(draft)["review_digest"]


def test_mismatched_post_read_can_restore_reviewed_preimage(draft, device, monkeypatch):
    record = approved_fixture(draft)
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    applied = simulate(draft, "apply")
    assert device.config != draft.before
    device.missing_read = True
    created = Event()
    create = PlatformStore.create_read_job

    def signal(*args, **kwargs):
        job = create(*args, **kwargs)
        created.set()
        return job

    monkeypatch.setattr(PlatformStore, "create_read_job", signal)
    with ThreadPoolExecutor(max_workers=1) as executor:
        result = executor.submit(draft.client.post, "/api/verify/intent", json=draft.args)
        assert created.wait(timeout=5)  # Safety: bound the offline queue rendezvous.
        read = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
        assert read.action == "read_verify"
        report = runner_agent._execute_job_inner(record_to_dict(read))
        signed = sign_result(draft.store.runner_hmac_secret(draft.runner.id), report)
        assert submit_job_result(draft.store, draft.runner, read.id, report, signed, read.lease_token)["ok"]
        assert result.result().json()["ok"] is False
    assert draft.store.get_change(applied.change_id).workflow_state == "rollback_available"
    assert draft.client.post("/api/lab/rollback", json=draft.args).json()["queued"]
    rollback = simulate(draft, "rollback")
    assert device.config == draft.before == device.reads[-1]
    assert not any(e.to_state == "verified" for e in draft.store.list_workflow_events(applied.change_id))
    print("C4 mismatched read", applied.change_id, "approval", record["review_digest"],
          "apply", applied.id, "verify", read.id, "verified False rollback", rollback.id, "exact preimage True")


def test_runner_must_reject_different_local_render_before_write(draft, device, monkeypatch):
    """Inject renderer drift after claim. The verification fragment alone cannot catch it."""
    from netcode import rendering

    record = approved_fixture(draft)
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    job = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    assert job.payload["rendered_config"] == record["plan"]["commands"]
    render = rendering.render_intent

    def different_render(*args, **kwargs):
        original = render(*args, **kwargs)
        changed = original.config.replace("name REVIEWED", "name DIFFERENT")
        assert changed != original.config
        return original.model_copy(update={"config": changed})

    monkeypatch.setattr(rendering, "render_intent", different_render)
    result = runner_agent._execute_job_inner(record_to_dict(job))
    print("C4 connector drift: queued matches review True, writes", len(device.commands) - 1,
          "exact preimage", device.config == draft.before, "result", result["status"])
    assert device.config == draft.before
    assert [action for action, _ in device.commands] == ["dry-run"]
    assert result["status"] == "fail"


def claimed_review(case, action):
    if action != "dry-run":
        approved_fixture(case)
    if action == "rollback":
        assert case.client.post("/api/lab/apply", json=case.args).json()["queued"]
        simulate(case, "apply")
    assert case.client.post("/api/lab/" + action, json=case.args).json()["queued"]
    job = case.store.claim_next_job(DEFAULT_ORG_ID, case.runner.pool, case.runner.id)
    assert job.action == "lab_" + action
    return record_to_dict(job)


@pytest.mark.parametrize("action", ["dry-run", "apply", "rollback"])
@pytest.mark.parametrize("drift", ["render", "rollback", "verification", "host", "platform", "port", "id"])
def test_runner_checks_local_plan_before_io(draft, device, monkeypatch, action, drift):
    from netcode import change_types, inventory, rendering

    job = claimed_review(draft, action)
    if drift == "render":
        original = rendering.render_intent

        def render(*args, **kwargs):
            result = original(*args, **kwargs)
            return result.model_copy(update={"config": result.config + "!"})

        monkeypatch.setattr(rendering, "render_intent", render)
    elif drift in {"rollback", "verification"}:
        spec = change_types.spec_for("custom_config")
        altered = (replace(spec, rollback=lambda _: "no vlan 993\n") if drift == "rollback"
                   else replace(spec, verification_hint=lambda _: {"check": "different"}))
        monkeypatch.setitem(change_types.REGISTRY, spec.key, altered)
    else:
        resolve = inventory.Inventory.find_device
        replacement = {"host": "unrelated.example.invalid", "platform": "cisco_ios",
                       "port": 2222, "id": "other"}[drift]
        monkeypatch.setattr(inventory.Inventory, "find_device",
                            lambda self, key: replace(resolve(self, key), **{drift: replacement}))
    monkeypatch.setattr(AristaEOSLabAdapter, "connect", lambda _: pytest.fail("adapter opened"))
    report = runner_agent._execute_job_inner(job)
    assert report["status"] == "fail" and report["evidence"]["write_started"] is False
    assert report["error"] == "review_mismatch"


@pytest.mark.parametrize("mutation", ["review_digest", "dry_run_job_id", "review_plan", "rendered_config",
                                      "device_id", "change_id", "org_id", "target_runner_id",
                                      "claimed_by", "idempotency_key", "action", "stripped", "changed_payload"])
def test_runner_refuses_missing_or_changed_receipt(draft, device, monkeypatch, mutation):
    job = claimed_review(draft, "apply")
    payload = job["payload"]
    if mutation == "stripped":
        for key in ("review_digest", "dry_run_job_id", "review_plan"):
            payload.pop(key, None)
    elif mutation == "changed_payload":
        payload["intent_yaml"] = payload["intent_yaml"].replace("no vlan 992", "no vlan 993")
    elif mutation in {"review_digest", "dry_run_job_id", "review_plan", "rendered_config"}:
        payload.pop(mutation, None)
    else:
        job[mutation] = "lab_rollback" if mutation == "action" else "other"
    monkeypatch.setattr(AristaEOSLabAdapter, "connect", lambda _: pytest.fail("adapter opened"))
    result = runner_agent._execute_job_inner(job)
    assert result["status"] == "fail" and result["evidence"]["write_started"] is False


def test_runner_ledger_applies_once_and_preserves_local_policy(draft, device, monkeypatch, tmp_path):
    job = claimed_review(draft, "apply")
    monkeypatch.setattr(runner_agent, "OPERATION_LEDGER_FILE", tmp_path / "offline-ledger.db")
    first = runner_agent._execute_job(job)
    assert first["status"] == "pass"
    assert first["evidence"]["review_digest"] == job["payload"]["review_digest"]
    assert first["evidence"]["review_job_id"] == job["id"]
    assert runner_agent._execute_job(job) == first
    assert [action for action, _ in device.commands] == ["dry-run", "apply"]


def test_runner_matching_revision_does_not_skip_local_policy(draft, device, monkeypatch):
    from netcode import runner_checks

    job = claimed_review(draft, "apply")
    monkeypatch.setattr(runner_checks, "local_policy_gate", lambda *_: {"ok": False, "message": "denied"})
    monkeypatch.setattr(AristaEOSLabAdapter, "connect", lambda _: pytest.fail("adapter opened"))
    result = runner_agent._execute_job_inner(job)
    assert result["status"] == "fail" and result["evidence"]["local_policy"]["ok"] is False


@pytest.mark.parametrize("source", ["previous", "missing"])
def test_dry_run_proof_must_identify_the_current_job(draft, device, source):
    assert draft.client.post("/api/lab/dry-run", json=draft.args).json()["queued"]
    job = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    earlier = runner_agent._execute_job_inner(record_to_dict(job))
    assert earlier["status"] == "pass"
    # Even a correctly signed result must identify this specific attempt.
    evidence = earlier["evidence"]
    if source == "previous":
        evidence["review_job_id"] = "other-attempt"
    else:
        evidence.pop("review_job_id", None)
    signed = sign_result(draft.store.runner_hmac_secret(draft.runner.id), earlier)
    assert submit_job_result(draft.store, draft.runner, job.id, earlier, signed, job.lease_token)["ok"]
    assert not review(draft)["review_digest"]
    assert submit(draft, "f" * 64).status_code == 409


@pytest.mark.parametrize("key", ["review_digest", "review_job_id", "dry_run_job_id"])
def test_misbound_apply_confirmation_never_authorizes_next_action(draft, device, key):
    approved_fixture(draft)
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    job = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    report = runner_agent._execute_job_inner(record_to_dict(job))
    assert report["status"] == "pass"
    report["evidence"][key] = "other"
    signature = sign_result(draft.store.runner_hmac_secret(draft.runner.id), report)
    assert submit_job_result(draft.store, draft.runner, job.id, report, signature, job.lease_token)["ok"]
    assert draft.client.post("/api/lab/rollback", json=draft.args).status_code in {400, 409}
    assert not any(row.action == "lab_rollback" for row in draft.store.list_jobs())


def test_failed_write_recovery_keeps_unverified_apply_out_of_success(draft, device, monkeypatch, tmp_path):
    """Measure the existing failure state and rollback gate without authorizing a new write."""
    approved_fixture(draft)
    monkeypatch.setattr(runner_agent, "OPERATION_LEDGER_FILE", tmp_path / "failed-ledger.db")
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    job = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    device.mismatch = True
    report = runner_agent._execute_job(record_to_dict(job))
    assert report["status"] == "fail" and device.config != draft.before
    assert runner_agent._execute_job(record_to_dict(job)) == report
    assert [op for op, _ in device.commands] == ["dry-run", "apply"]
    signature = sign_result(draft.store.runner_hmac_secret(draft.runner.id), report)
    assert submit_job_result(draft.store, draft.runner, job.id, report, signature, job.lease_token)["ok"]
    restarted = PlatformStore(WorkspacePaths(tmp_path))
    change = restarted.get_change(job.change_id)
    assert change.workflow_state == "failed"
    assert not any(event.to_state == "verified" for event in restarted.list_workflow_events(job.change_id))
    rollback = draft.client.post("/api/lab/rollback", json=draft.args).json()
    queued = bool(rollback.get("queued"))
    print("C4 immediate failure", change.workflow_state, "replayed writes", len(device.commands) - 2,
          "rollback queued", queued, "exact preimage", device.config == draft.before,
          "current state", restarted.get_change(job.change_id).workflow_state)
    assert not any(job.status == "queued" and job.action == "lab_apply" for job in restarted.list_jobs())


def test_runner_dry_retry_replaces_receipt_and_denied_apply_stays_denied(draft, device, monkeypatch, tmp_path):
    from netcode import runner_checks

    monkeypatch.setattr(runner_agent, "OPERATION_LEDGER_FILE", tmp_path / "dry-retry.db")
    receipts = []
    # First check and explicit repeated read. No write can use the old receipt.
    for _ in range(2):
        assert draft.client.post("/api/lab/dry-run", json=draft.args).json()["queued"]
        job = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
        result = runner_agent._execute_job(record_to_dict(job))
        assert result["status"] == "pass" and result["evidence"]["review_job_id"] == job.id
        signed = sign_result(draft.store.runner_hmac_secret(draft.runner.id), result)
        assert submit_job_result(draft.store, draft.runner, job.id, result, signed, job.lease_token)["ok"]
        receipts.append(review(draft)["review_digest"])
    old, current = receipts
    assert old and current and old != current
    assert submit(draft, old).status_code == 409
    assert submit(draft, current).status_code == 200
    assert draft.client.post("/api/lab/apply", json=draft.args).json()["queued"]
    apply = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    monkeypatch.setattr(runner_checks, "local_policy_gate", lambda *_: {"ok": False, "message": "denied"})
    denied = runner_agent._execute_job(record_to_dict(apply))
    assert denied["status"] == "fail" and denied["evidence"]["local_policy"]["ok"] is False
    assert [action for action, _ in device.commands] == ["dry-run", "dry-run"]


def test_adapter_rollback_drift_is_checked_before_opening_session(draft, device, monkeypatch):
    from netcode import lab

    job = claimed_review(draft, "rollback")
    monkeypatch.setattr(lab, "rollback_config", lambda intent: "no vlan 993\n")
    monkeypatch.setattr(AristaEOSLabAdapter, "connect", lambda _: pytest.fail("adapter opened"))
    refused = runner_agent._execute_job_inner(job)
    assert refused["status"] == "fail" and refused["evidence"]["write_started"] is False
    assert [action for action, _ in device.commands] == ["dry-run", "apply"]


def failed_apply(case, box, monkeypatch, tmp_path, *, mutate=None):
    monkeypatch.setattr(runner_agent, "OPERATION_LEDGER_FILE", tmp_path / "c4-recovery.db")
    record = approved_fixture(case)
    assert case.client.post("/api/lab/apply", json=case.args).json()["queued"]
    job = case.store.claim_next_job(DEFAULT_ORG_ID, case.runner.pool, case.runner.id)
    box.mismatch = True
    result = runner_agent._execute_job(record_to_dict(job))
    assert result["status"] == "fail" and box.config != case.before
    if mutate:
        mutate(result["evidence"])
    signed = sign_result(case.store.runner_hmac_secret(case.runner.id), result)
    assert submit_job_result(case.store, case.runner, job.id, result, signed, job.lease_token)["ok"]
    return {**case.args, "recovery": {"apply_job_id": job.id, "operator_ack": True,
            "approved_by": "codex-offline-lab", "expected_intent_digest": record["review_digest"]}}


def recover_once(case, args):
    request = case.client.post("/api/lab/rollback", json=args)
    assert request.status_code == 200 and request.json().get("queued")
    job = case.store.claim_next_job(DEFAULT_ORG_ID, case.runner.pool, case.runner.id)
    assert job and job.action == "lab_rollback"
    assert job.payload["recovery"]["apply_job_id"] == args["recovery"]["apply_job_id"]
    result = runner_agent._execute_job(record_to_dict(job))
    assert runner_agent._execute_job(record_to_dict(job)) == result
    signed = sign_result(case.store.runner_hmac_secret(case.runner.id), result)
    assert submit_job_result(case.store, case.runner, job.id, result, signed, job.lease_token)["ok"]
    return job, result


def test_postwrite_recovery_exact_after_restart(draft, device, monkeypatch, tmp_path):
    args = failed_apply(draft, device, monkeypatch, tmp_path)
    draft.store = PlatformStore(WorkspacePaths(tmp_path))
    assert not draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    job, result = recover_once(draft, args)
    assert result["status"] == "pass" and result["evidence"]["exact_restoration"] is True
    assert device.reads[-1] == device.config == draft.before
    assert draft.store.get_change(job.change_id).workflow_state == "rolled_back"
    assert not draft.client.post("/api/lab/rollback", json=args).json().get("queued")
    assert not any(e.to_state == "verified" for e in draft.store.list_workflow_events(job.change_id))
    assert [action for action, _ in device.commands] == ["dry-run", "apply", "rollback"]
    print("C4 exact recovery", job.change_id, args["recovery"]["apply_job_id"], job.id,
          "restored", device.config == draft.before, "apply 1 rollback 1 verified 0")


@pytest.mark.parametrize("bad", ["ack", "attempt", "review", "actor", "missing", "signature", "preimage",
                                 "commit", "verification", "runner", "intent", "scope", "approval"])
def test_postwrite_recovery_requires_bound_evidence(draft, device, monkeypatch, tmp_path, bad):
    def corrupt(evidence):
        if bad in {"commit", "verification", "preimage"}:
            evidence.pop({"commit": "commit_accepted", "verification": "verification",
                          "preimage": "rollback_state"}[bad], None)
    args = failed_apply(draft, device, monkeypatch, tmp_path, mutate=corrupt)
    auth = args["recovery"]
    if bad == "ack":
        auth["operator_ack"] = False
    elif bad == "attempt":
        auth["apply_job_id"] = "unrelated"
    elif bad == "actor":
        auth["approved_by"] = ""
    elif bad == "review":
        auth["expected_intent_digest"] = "wrong"
    elif bad == "missing":
        args.pop("recovery")
    elif bad == "intent":
        path = Path(args["intent_path"])
        write_yaml(path, {**read_yaml(path), "site": "changed"})
    elif bad == "scope":
        args["device_id"] = "different"
    elif bad in {"runner", "signature", "approval"}:
        with draft.store._connect() as conn:
            if bad == "approval":
                conn.execute("UPDATE workflow_events SET evidence_json='{}' WHERE action='approve'")
            else:
                field = "signature" if bad == "signature" else "target_runner_id"
                conn.execute(f"UPDATE jobs SET {field}='other' WHERE id=?", (auth["apply_job_id"],))
    response = draft.client.post("/api/lab/rollback", json=args)
    assert not response.json().get("queued")
    assert draft.store.get_change(args["change_id"]).workflow_state == "failed"
    assert not any(job.action == "lab_rollback" for job in draft.store.list_jobs())


@pytest.mark.parametrize("drift", ["unrelated", "partial", "duplicate", "no_change", "other_name", "empty"])
def test_postwrite_recovery_refuses_unsafe_fresh_state(draft, device, monkeypatch, tmp_path, drift):
    args = failed_apply(draft, device, monkeypatch, tmp_path)
    device.config = {"unrelated": device.config + "\ninterface Ethernet8", "partial": device.config.split("   name")[0],
                     "duplicate": device.config + "\nvlan 992", "no_change": draft.before,
                     "other_name": device.config.replace("REVIEWED", "OTHER"), "empty": ""}[drift]
    before = device.config
    _, result = recover_once(draft, args)
    assert result["status"] == "fail" and result["evidence"]["write_started"] is False
    assert device.config == before and len(device.commands) == 2  # dry run and apply only


def test_postwrite_recovery_absence_is_not_restoration(draft, device, monkeypatch, tmp_path):
    args = failed_apply(draft, device, monkeypatch, tmp_path)
    original = AristaEOSLabAdapter.config_session

    def drift(self, config, action):
        response = original(self, config, action)
        device.config += "\ninterface Ethernet8"
        return response

    monkeypatch.setattr(AristaEOSLabAdapter, "config_session", drift)
    job, result = recover_once(draft, args)
    assert result["status"] == "fail" and result["evidence"]["exact_restoration"] is False
    assert draft.store.get_change(job.change_id).workflow_state == "failed"
    assert device.config != draft.before and "vlan 992" not in device.config
    assert not draft.client.post("/api/lab/rollback", json=args).json().get("queued")


@pytest.mark.parametrize("case", ["legacy", "ledger", "proof", "dry_signature", "queued_drift"])
def test_postwrite_recovery_claim_and_dispatch(draft, device, monkeypatch, tmp_path, case):
    args = failed_apply(draft, device, monkeypatch, tmp_path)
    assert draft.client.post("/api/lab/rollback", json=args).json()["queued"]
    if case in {"proof", "dry_signature"}:
        action = "lab_apply" if case == "proof" else "lab_dry-run"
        with draft.store._connect() as conn:
            conn.execute("UPDATE jobs SET signature='wrong' WHERE action=?", (action,))
        assert not draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    else:
        job = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
        if case == "legacy":
            # An older connector must reject the operation, not execute plain rollback.
            assert job.payload["action"] not in {"apply", "rollback", "dry-run"}
        else:
            if case == "ledger":
                monkeypatch.setattr(runner_agent, "OPERATION_LEDGER_FILE", tmp_path / "other.db")
            else:
                device.config += "\ninterface Ethernet9"
            result = runner_agent._execute_job(record_to_dict(job))
            assert result["status"] == "fail" and result["evidence"]["write_started"] is False
    assert [op for op, _ in device.commands] == ["dry-run", "apply"]


@pytest.mark.parametrize("checkpoint_ok", [True, False])
def test_immutable_rollback_receipt_on_redelivery(draft, device, monkeypatch, tmp_path, checkpoint_ok):
    from netcode import runner_hub

    args = failed_apply(draft, device, monkeypatch, tmp_path)
    if not checkpoint_ok:
        def unavailable(*args, **kwargs):
            raise ValueError("offline checkpoint unavailable")

        monkeypatch.setattr(runner_hub, "rollback_change_candidates", unavailable)
    job, result = recover_once(draft, args)
    assert result["evidence"]["exact_restoration"] is True and device.config == draft.before
    reopened = PlatformStore(WorkspacePaths(tmp_path))
    change = reopened.get_change(job.change_id)
    assert change.result["network_model_rollback"]["ok"] is checkpoint_ok
    assert change.status == ("completed" if checkpoint_ok else "blocked")
    events = reopened.list_workflow_events(job.change_id)
    receipt = reopened.get_job(job.id)
    signed = sign_result(reopened.runner_hmac_secret(draft.runner.id), result)
    assert receipt.signature == signed
    assert "network_model_rollback" not in result
    assert runner_hub.canonical_json(receipt.result) == runner_hub.canonical_json(result)
    replay = submit_job_result(reopened, draft.runner, job.id, result, signed, job.lease_token)
    assert replay["ok"] and replay["replayed"] and replay["job"]["result"] == result
    assert not submit_job_result(reopened, draft.runner, job.id, change.result, signed, job.lease_token)["ok"]
    assert not submit_job_result(reopened, draft.runner, job.id, result, "invalid", job.lease_token)["ok"]
    assert reopened.get_change(job.change_id) == change and reopened.get_job(job.id) == receipt
    assert reopened.list_workflow_events(job.change_id) == events
    assert [op for op, _ in device.commands] == ["dry-run", "apply", "rollback"]
    print("C4 receipt checkpoint_ok", checkpoint_ok, "immutable True replay True duplicate transitions 0")


@pytest.mark.parametrize("field", ["recovery_for", "review_job_id", "review_digest", "dry_run_job_id",
                                   "exact_restoration", "device_id", "action"])
def test_immutable_rollback_requires_bound_success(draft, device, monkeypatch, tmp_path, field):
    args = failed_apply(draft, device, monkeypatch, tmp_path)
    assert draft.client.post("/api/lab/rollback", json=args).json()["queued"]
    claim = draft.store.claim_next_job(DEFAULT_ORG_ID, draft.runner.pool, draft.runner.id)
    result = runner_agent._execute_job(record_to_dict(claim))
    assert result["status"] == "pass"
    mismatched = json.loads(json.dumps(result))
    if field in {"action", "device_id"}:
        mismatched[field] = "other"
    else:
        mismatched["evidence"][field] = False if field == "exact_restoration" else "other"

    def send(body):
        signature = sign_result(draft.store.runner_hmac_secret(draft.runner.id), body)
        return submit_job_result(draft.store, draft.runner, claim.id, body, signature, claim.lease_token)

    assert not send(mismatched)["ok"]
    assert draft.store.get_change(claim.change_id).workflow_state == "failed"
    assert draft.store.get_job(claim.id).status == "running"
    assert send(result)["ok"]
    assert draft.store.get_change(claim.change_id).workflow_state == "rolled_back"
    assert [op for op, _ in device.commands] == ["dry-run", "apply", "rollback"]


def test_outcome_reader_rechecks_original_job_proofs(draft, device, monkeypatch):
    # The existing fixture is deliberately unscoped. Even with a successful workflow
    # it can never become a customer's memory just because a hostname matches.
    test_independent_verification_and_rollback(draft, device, monkeypatch, False)
    db = draft.store
    target = draft.args["device_id"]
    change = db.get_change(draft.args["change_id"])
    actor = "operator"
    args = (DEFAULT_ORG_ID,actor,"test-environment",draft.runner.id,[target])
    assert not db.rez_outcomes(*args)
    origin = db.rez_proposal(change.id)
    evidence = dict(origin.evidence,network_model={"environment_id":args[2],"parent_revision_id":"initial"})

    # Negative fixture mutations on in-memory row copies; never edit accepted ledger entries.
    with db._connect() as conn:
        row = conn.execute("SELECT * FROM changes WHERE id=?", (change.id,)).fetchone()
        signer = db.runner_hmac_secret(draft.runner.id)
        def lookup():
            return db._rez_outcome(conn,row,DEFAULT_ORG_ID,args[2],target,draft.runner.id,signer)
        event = db._workflow_event
        def scoped(value):
            item = event(value)
            return replace(item,evidence=evidence) if item.id==origin.id else item
        monkeypatch.setattr(db,"_workflow_event",scoped)
        expected = lookup()
        assert expected["verification_passed"] and expected["rollback_job_id"]==change.last_job_id
        jobs = db._job
        for bad in ("lab_dry-run","lab_apply","read_verify","lab_rollback"):
            def altered(value):
                item = jobs(value)
                return replace(item,signature="invalid") if item.action==bad else item
            with monkeypatch.context() as patch:
                patch.setattr(db,"_job",altered)
                with pytest.raises(ValueError):
                    lookup()
        for bad in ("review_digest","read_job_id","apply_job_id","device_id","ok"):
            def wrong(value):
                item = scoped(value)
                if item.action=="verify":
                    return replace(item,evidence=dict(item.evidence, **{bad:False if bad=="ok" else "wrong"}))
                return item
            with monkeypatch.context() as patch:
                patch.setattr(db,"_workflow_event",wrong)
                try:
                    rejected = lookup()
                except ValueError:
                    rejected = None
                assert rejected is None
        assert lookup()==expected
    assert not db.rez_outcomes(*args)
