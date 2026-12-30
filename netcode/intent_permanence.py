"""Bind a separate, explicit decision about intended state to a reviewed change."""
from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path

from netcode.network_model import NetworkModelError, revision_content_sha256, utc_now
from netcode.network_model_store import NetworkModelRepository


def plan_digest(revision):
    # Approval changes binding modes, not the reviewed design. Check the actual
    # approved envelope separately, including actor, date and authoritative modes.
    bindings = {k: dict(v, mode="authoritative") for k, v in revision["authority_bindings"].items()}
    return revision_content_sha256(dict(revision, approval=None, authority_bindings=bindings))


def _approved(revision):
    approval = revision.get("approval") or {}
    if (not approval.get("approved_by") or not approval.get("approved_at")
            or approval.get("content_sha256") != revision_content_sha256(revision)):
        raise NetworkModelError("The approved revision failed its integrity check.")


def intent_hash(change):
    try:
        return hashlib.sha256(Path(change.intent_path).read_bytes()).hexdigest()
    except OSError as exc:
        raise NetworkModelError("The reviewed intent file is unavailable.") from exc


def _members(store, org, ids, rollout, links):
    if rollout:
        group = store.get_rollout(rollout)
        targets = store.list_rollout_targets(rollout)
        if group["org_id"] != org or not targets or len(targets) != len(ids):
            raise NetworkModelError("Fleet membership changed.")
        expected = {t["change_id"]: (t["device_id"], t["intent_path"]) for t in targets}
    members = []
    for cid in sorted(ids):
        change = store.get_change(cid)
        if change.org_id != org or not change.device_id or (
                rollout and expected.get(cid) != (change.device_id, change.intent_path)):
            raise NetworkModelError("Change scope does not match the reviewed targets.")
        digest = intent_hash(change)
        if links[cid].get("intent_hash") != digest or links[cid].get("device_id") != change.device_id:
            raise NetworkModelError("The proposal no longer matches its target or plan. Rebuild it.")
        members.append((cid, change.device_id, digest))
    return members


def target_ids(store, rollout):
    return [target["change_id"] for target in store.list_rollout_targets(rollout)]


def review(store, org, ids, rollout="", *, restoring=False):
    repo = NetworkModelRepository(store)
    if not ids or not all(ids) or len(set(ids)) != len(ids):
        raise NetworkModelError("A distinct change is required for every device.")
    linked = repo.revisions_for_link(org, link_type="change", external_id=next(iter(ids)))
    if not linked:
        return None
    # Safety: approval must identify exactly one revision.
    if len(linked) != 1:
        raise NetworkModelError("Ambiguous model revision.")
    summary, = linked
    env, rid = summary["environment_id"], summary["revision_id"]
    revision = repo.get_revision(org, env, rid)
    links = repo.list_links(org, env, rid)
    parent = repo.get_revision(org, env, revision["parent_revision_id"])
    head = repo.active_revision_summary(org, env) or {}
    if (revision["source"]["type"] != "netcode_change"
            or {l["external_id"] for l in links if l["link_type"] == "change"} != set(ids)
            or head.get("revision_id") != (rid if restoring else parent["revision_id"])
            or revision["status"] not in ({"active"} if restoring else {"proposed", "in_review", "approved"})):
        raise NetworkModelError("Review the full change set against the current baseline.")
    _approved(parent)
    if revision["status"] in {"approved", "active"}:
        _approved(revision)
    bindings = {link["external_id"]: link["metadata"] for link in links if link["link_type"] == "change"}
    members = _members(store, org, ids, rollout, bindings)
    subjects = {rid, parent["revision_id"], *ids, *(device for _, device, _ in members)}
    parent_links = repo.list_links(org, env, parent["revision_id"])
    if any(l["link_type"] == "quarantine" or l["metadata"].get("quarantined") for l in links + parent_links):
        raise NetworkModelError("Quarantined model evidence cannot update intent.")
    cursor = ""
    while True:
        page = repo.list_conflicts(org, env, status="", cursor=cursor)
        # As in direct design review, resolving an identity conflict requires a fresh proposal.
        if any(c["details"].get("revision_id") == rid
               or (c["status"] == "open" and (c["subject_id"] in subjects
                   or c["details"].get("revision_id") == parent["revision_id"]))
               for c in page["conflicts"]):
            raise NetworkModelError("Resolve the model conflict before updating intent.")
        cursor = page["next_cursor"]
        if not cursor:
            break
    content = [org, env, rid, plan_digest(revision), revision_content_sha256(parent), rollout, members]
    return {"revision_id": rid, "parent_revision_id": parent["revision_id"], "environment_id": env,
            "target_count": len(ids), "digest": hashlib.sha256(json.dumps(content).encode()).hexdigest()}


def preview(store, org, ids, rollout=""):
    try:
        return review(store, org, ids, rollout)
    except (KeyError, ValueError) as exc:
        return {"unavailable": str(exc) if isinstance(exc, NetworkModelError) else "Review is unavailable."}


def decision(store, org, ids, rollout, reviewer, user_id, permanence, digest):
    if permanence == "temporary" and digest is None:
        return {"permanence": permanence}
    if permanence != "permanent" or not digest or not reviewer:
        raise NetworkModelError("A permanent change needs a separate review of the exact baseline.")
    snapshot = review(store, org, ids, rollout)
    if not snapshot or snapshot["digest"] != digest:
        raise NetworkModelError("The reviewed baseline or target changed. Reopen the review.")
    return {"permanence": permanence, "intent_decision": {
        **snapshot, "rollout_id": rollout, "reviewer": reviewer, "reviewer_id": user_id,
        "reviewed_at": utc_now(), "source": "netcode_fleet" if rollout else "netcode_change",
    }}


def consent(store, cid):
    receipt = store.review_receipt(cid)
    if receipt.get("permanence") != "permanent":
        return None
    stamp = receipt.get("intent_decision") or {}
    if (not stamp.get("digest") or not stamp.get("reviewed_at") or not stamp.get("reviewer")
            or stamp["reviewer"] != receipt.get("approved_by")
            or stamp.get("reviewer_id") != receipt.get("approved_by_user_id")
            or stamp.get("rollout_id") != (receipt.get("rollout_id") or "")):
        raise NetworkModelError("The permanent approval is not attributable.")
    return stamp


def require_current(store, change, *, restoring=False):
    stamp = consent(store, change.id)
    if not stamp:
        return None
    rollout = stamp["rollout_id"]
    ids = target_ids(store, rollout) if rollout else [change.id]
    current = review(store, change.org_id, ids, rollout, restoring=restoring)
    if change.id not in ids or not current or any(stamp.get(k) != v for k, v in current.items()):
        raise NetworkModelError("The change no longer matches the approved design.")
    return stamp


def _operation(store, change, action):
    event = store.last_action(change.id, action)
    evidence = (event.evidence or {}) if event else {}
    if (not event or not evidence.get("job_id") or evidence.get("status") != "completed"
            or evidence.get("job_id") != change.last_job_id):
        raise NetworkModelError("Missing completed device operation receipt.")
    job = store.get_job(evidence["job_id"])
    # The local executor and signed hub record rollback before closing the job.
    result = change.result if action == "rollback" else job.result
    if (job.change_id != change.id or job.org_id != change.org_id or job.action != "lab_" + action
            or (action == "apply" and job.status != "completed")
            or (job.claimed_by and (not evidence.get("signature_valid") or evidence.get("runner_id") != job.claimed_by))
            or not result or result.get("status") != "pass" or result.get("action") != action
            or result.get("device_id") != change.device_id or result.get("quarantined")
            or (result.get("evidence") or {}).get("quarantined")):
        raise NetworkModelError("The operation receipt does not verify the reviewed device.")
    if action == "rollback":
        proof = (result.get("evidence") or {}).get("verification")
        if not isinstance(proof, dict) or not proof or proof.get("quarantined") or (
                proof.get("ok", True) is not True or proof.get("passed", True) is not True
                or proof.get("status", "pass") != "pass"):
            raise NetworkModelError("Rollback needs a successful restoration read.")
    return event


def _check_connector(store, change, proof):
    from netcode.runner_hub import sign_result

    applied = store.get_job(change.last_job_id)
    if not applied.claimed_by:
        if applied.pool or applied.target_runner_id:
            raise NetworkModelError("The apply has no executing connector.")
        return
    if not proof.get("read_job_id"):
        raise NetworkModelError("Missing device verification receipt.")
    read = store.get_job(proof["read_job_id"])
    secret = store.runner_hmac_secret(applied.claimed_by)
    for job in (applied, read):
        if (job.claimed_by != applied.claimed_by or job.target_runner_id not in (None, applied.claimed_by)
                or job.org_id != change.org_id or job.change_id != change.id or job.status != "completed"
                or job.device_id != change.device_id or not job.result or job.result.get("device_id") != change.device_id
                or not job.payload or not hmac.compare_digest(sign_result(secret, job.result), job.signature or "")):
            raise NetworkModelError("Invalid or mismatched connector evidence.")
    verified = read.result.get("verification") or read.result
    if (read.action != "read_verify" or read.created_at < applied.updated_at
            or read.payload.get("present") is not True or read.result.get("ok") is not True
            or read.result.get("quarantined") or verified.get("quarantined")
            or verified.get("status", "pass") != "pass" or verified.get("ok", True) is not True
            or read.payload.get("intent_yaml") != applied.payload.get("intent_yaml")
            or read.payload.get("intent_yaml") != Path(change.intent_path).read_text(encoding="utf-8")):
        raise NetworkModelError("The connector did not verify the applied plan.")


def checked_decision(store, revision, ids, *, restoring=False):
    first = store.get_change(next(iter(ids)))
    stamp = require_current(store, first, restoring=restoring)
    if not stamp or stamp["revision_id"] != revision["revision_id"]:
        raise NetworkModelError("Device approval alone does not authorize a permanent baseline.")
    rollout = stamp["rollout_id"]
    if rollout:
        group = store.get_rollout(rollout)
        if (group["status"] != "completed" or group["approved_by"] != stamp["reviewer"]
                or any(t["status"] != "passed" for t in store.list_rollout_targets(rollout))):
            raise NetworkModelError("All fleet targets must pass before updating intent.")
    receipts = {}
    for cid in ids:
        change = store.get_change(cid)
        if consent(store, cid) != stamp or change.status != "completed":
            raise NetworkModelError("The targets do not share a successful, reviewed decision.")
        event = _operation(store, change, "rollback" if restoring else "apply")
        if event.created_at < stamp["reviewed_at"].replace("Z", "+00:00"):
            raise NetworkModelError("The operation predates the approval.")
        receipts[cid] = {"job_id": change.last_job_id, "event_id": event.id}
        if restoring:
            if change.workflow_state != "rolled_back":
                raise NetworkModelError("Awaiting verified rollback on all targets.")
            continue
        read = store.last_action(cid, "fleet_verify" if rollout else "verify")
        proof = (read.evidence or {}) if read else {}
        if (not read or read.created_at < event.created_at or proof.get("intent_digest") != stamp["digest"]
                or proof.get("apply_job_id") != change.last_job_id or proof.get("quarantined")
                or proof.get("ok") is not True or proof.get("status", "pass") != "pass"
                or (rollout and proof.get("rollout_id") != rollout)):
            raise NetworkModelError("No successful verification matches this approved apply.")
        _check_connector(store, change, proof)
        receipts[cid]["verification_event_id"] = read.id
        if proof.get("read_job_id"):
            receipts[cid]["read_job_id"] = proof["read_job_id"]
    return {**stamp, "receipts": receipts}
