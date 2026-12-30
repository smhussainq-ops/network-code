"""Fleet rollouts: one intent orchestrated across many devices as
canary -> batch waves with auto-halt on first failure.

Design: a rollout is NOT a new execution path. Every target device gets its
own change record and runs the existing single-change safety spine
(plan -> policy gate -> dry-run proof -> apply -> verify) through the normal
job queue, so per-device evidence and the state machine come for free. This
module only adds the wave structure, the sequencing, and the halt logic.

Also here: the fleet drift sweep — per-device drift (live state vs the
aggregate committed baseline) across the whole inventory in one pass.
"""

from __future__ import annotations

import json
import threading
import time
import traceback
import uuid
from pathlib import Path
from typing import Any, Callable

from netcode.drift import aggregate_device_vlans
from netcode.diagnostics_handoff import attach_verification_handoff
from netcode.inventory import Inventory
from netcode.jobs import JobRunner, execution_mode, runner_pool, verification_target
from netcode.models import load_intent
from netcode.orchestrator import create_desired_state_intent, run_static_pipeline
from netcode.adapters.registry import AdapterRegistry
from netcode.paths import WorkspacePaths
from netcode.scale import rollout_plan
from netcode.store import DEFAULT_ORG_ID, TERMINAL_JOB_STATUSES, PlatformStore, change_audit_id, record_to_dict
from netcode.ui_config import configured_inventory_path
from netcode.workflow import state_after_static_validation
from netcode.intent_permanence import consent, decision, preview, require_current, target_ids
from netcode.network_model_lifecycle import approve_change_candidates, activate_change_candidates
from netcode.network_model_store import NetworkModelRepository

# Per-action deadline for a queued runner job (connect + execute + report).
JOB_WAIT_SECONDS = 300
JOB_POLL_SECONDS = 2.0
# Verify/drift are synchronous read jobs; runner reads fail closed at 30s.
READ_WAIT_SECONDS = 90

_ROLLOUT_THREADS: dict[str, threading.Thread] = {}
_THREADS_LOCK = threading.Lock()

_DRIFT_LOCK = threading.Lock()
# Keyed by org_id: one org's sweep must be invisible to another and must never
# block another org from refreshing its own.
_DRIFT_STATES: dict[str, dict[str, Any]] = {}


def rez_change_id(rollout: dict[str, Any]) -> str:
    """Stable, human-readable alias for the canonical rollout UUID.

    The full UUID remains the database/audit key. The dated alias is safe to
    quote in tickets and change windows without replacing that canonical ID.
    """
    return change_audit_id(str(rollout.get("id") or ""), str(rollout.get("created_at") or ""))


def device_audit_ref(change_id: str | None) -> str:
    canonical = "".join(ch for ch in str(change_id or "") if ch.isalnum()).upper()
    return f"REZ-DEV-{canonical[:12]}" if canonical else ""


def annotate_rollout_audit(
    rollout: dict[str, Any],
    targets: list[dict[str, Any]],
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Add audit correlation without mutating persisted records."""
    enriched_rollout = dict(rollout)
    parent_ref = rez_change_id(enriched_rollout)
    enriched_targets: list[dict[str, Any]] = []
    for target in targets:
        enriched = dict(target)
        enriched["audit_ref"] = device_audit_ref(enriched.get("change_id"))
        enriched["rez_change_id"] = parent_ref
        enriched_targets.append(enriched)

    statuses = [str(target.get("status") or "").lower() for target in enriched_targets]
    stages = [str(target.get("stage") or "").lower() for target in enriched_targets]
    applied = sum(
        1
        for status, stage in zip(statuses, stages)
        if status in {"passed", "completed", "verified"} or stage in {"verify", "done"}
    )
    enriched_rollout["rez_change_id"] = parent_ref
    enriched_rollout["audit"] = {
        "canonical_rollout_id": str(enriched_rollout.get("id") or ""),
        "device_change_records": sum(1 for target in enriched_targets if target.get("change_id")),
        "applied_devices": applied,
        "verified_devices": sum(1 for status in statuses if status in {"passed", "completed", "verified"}),
        "failed_devices": sum(1 for status in statuses if status in {"failed", "blocked", "error"}),
        "created_at": enriched_rollout.get("created_at"),
        "updated_at": enriched_rollout.get("updated_at"),
    }
    return enriched_rollout, enriched_targets


def _empty_drift_state() -> dict[str, Any]:
    return {"status": "never_run", "started_at": None, "finished_at": None,
            "progress": {"done": 0, "total": 0}, "devices": [], "report_path": None}


# ── Rollout planning ─────────────────────────────────────────────────────────

def plan_fleet_rollout(
    p: WorkspacePaths,
    *,
    change_type: str,
    values: dict[str, Any],
    device_ids: list[str] | None,
    device_group: str | None,
    canary_size: int,
    batch_size: int,
    description: str,
    requested_by: str,
    org_id: str = DEFAULT_ORG_ID,
    created_by_user_id: str | None = None,
    parent_rollout_id: str | None = None,
    retry_scope: str | None = None,
) -> dict[str, Any]:
    """Create a rollout: resolve targets, compute waves, and build a per-device
    intent + change + static plan. Fail-closed: if ANY device fails the static
    pipeline (validation/policy), the rollout is blocked and cannot start."""
    if canary_size < 1:
        raise ValueError("canary_size must be at least 1 — the canary is the point.")
    if batch_size < 1:
        raise ValueError("batch_size must be at least 1.")
    inventory = Inventory(configured_inventory_path(p))
    store = PlatformStore(p)

    from netcode.change_types import spec_for
    try:
        spec_for(change_type)  # unknown change type fails HERE, before any row exists
    except Exception as exc:
        raise ValueError(f"Unknown change type '{change_type}'.") from exc

    if device_ids:
        selected_metadata: dict[str, dict[str, Any]] = {}
        selected: list[str] = []
        unknown: list[str] = []
        for requested_id in device_ids:
            inventory_device = inventory.find_device(requested_id)
            if inventory_device:
                canonical_id = inventory_device.id
                metadata = {"site": inventory_device.site, "platform": inventory_device.platform}
            else:
                catalog_device = store.resolve_device(org_id, requested_id)
                if not catalog_device:
                    unknown.append(requested_id)
                    continue
                canonical_id = str(catalog_device["canonical_id"])
                metadata = {
                    "site": catalog_device.get("site"),
                    "platform": catalog_device.get("platform"),
                }
            if canonical_id not in selected_metadata:
                selected.append(canonical_id)
                selected_metadata[canonical_id] = metadata
        if unknown:
            raise ValueError(f"Unknown devices (not in source of truth): {', '.join(unknown)}")
    elif device_group:
        selected = [d.id for d in inventory.by_id.values() if device_group in d.groups]
        selected_metadata = {
            device.id: {"site": device.site, "platform": device.platform}
            for device in inventory.by_id.values()
            if device.id in selected
        }
        if not selected:
            raise ValueError(f"No devices in group '{device_group}'.")
    else:
        raise ValueError("Pick targets: device_ids or device_group.")

    unsupported: list[str] = []
    for selected_id in selected:
        platform = str(selected_metadata[selected_id].get("platform") or "unknown")
        support = AdapterRegistry.execution_support(platform, change_type)
        if not support["supported"]:
            available = ", ".join(support["supported_change_types"]) or "none"
            unsupported.append(
                f"{selected_id} ({support['platform']}; supported change types: {available})"
            )
    if unsupported:
        raise ValueError(
            f"Governed '{change_type}' execution is not available for: " + "; ".join(unsupported)
        )

    waves_plan = rollout_plan(p, selected, canary_size=canary_size, batch_size=batch_size)
    waves: list[list[str]] = [waves_plan["canaries"]] + waves_plan["batches"]

    rollout = store.create_rollout(
        description=description or f"{change_type} to {len(selected)} devices",
        change_type=change_type, values=values,
        canary_size=canary_size, batch_size=batch_size,
        requested_by=requested_by, org_id=org_id, created_by_user_id=created_by_user_id,
        parent_rollout_id=parent_rollout_id, retry_scope=retry_scope,
    )
    rollout_id = rollout["id"]
    parent_audit_id = rez_change_id(rollout)

    blocked: list[str] = []
    try:
        for wave_index, wave in enumerate(waves):
            for device_id in wave:
                device = selected_metadata[device_id]
                built_path = create_desired_state_intent(
                    p, change_type=change_type, site=str(device.get("site") or "fleet"),
                    device_id=device_id, requested_by=requested_by, values=values,
                )
                # Re-home the intent under a rollout-unique path: the default
                # intents/<site>/<slug>.yaml has no device/rollout in the name, so
                # two targets (or two rollouts) would silently share one file.
                intent_path = p.intents / "fleet" / rollout_id[:8] / f"{device_id}.yaml"
                intent_path.parent.mkdir(parents=True, exist_ok=True)
                intent_path.write_text(built_path.read_text(encoding="utf-8"), encoding="utf-8")
                change = store.create_change(
                    intent_path, device_id, requested_by=requested_by,
                    org_id=org_id, created_by_user_id=created_by_user_id,
                )
                store.add_rollout_target(rollout_id, device_id, wave_index,
                                         change_id=change.id, intent_path=str(intent_path))
                result = run_static_pipeline(
                    p,
                    intent_path,
                    org_id=org_id,
                    platform=str(device.get("platform") or "unknown"),
                )
                passed = result.status == "pass"
                workflow = state_after_static_validation(passed)
                stored_result = result.model_dump()
                stored_result.update({"rollout_id": rollout_id, "rez_change_id": parent_audit_id})
                if parent_rollout_id:
                    stored_result.update({"parent_rollout_id": parent_rollout_id, "retry_scope": retry_scope})
                store.update_change(change.id, "validated" if passed else "blocked",
                                    stored_result, workflow_state=workflow.state)
                store.record_workflow_event(
                    change.id, "plan", "draft", workflow.state,
                    f"[{parent_audit_id}] {workflow.message}",
                    {
                        "rollout_id": rollout_id,
                        "rez_change_id": parent_audit_id,
                        "wave_index": wave_index,
                        "parent_rollout_id": parent_rollout_id,
                        "retry_scope": retry_scope,
                    },
                )
                if passed:
                    store.update_rollout_target(rollout_id, device_id, stage="planned",
                                                message="Static plan + policy gate passed.")
                else:
                    blocked.append(device_id)
                    failing = [c.message for c in result.validation.checks if c.status != "pass"][:2]
                    store.update_rollout_target(rollout_id, device_id, status="blocked", stage="plan",
                                                message="; ".join(failing) or "Static validation failed.")
    except Exception as exc:  # noqa: BLE001 — a half-planned rollout must be terminal, never startable
        store.update_rollout(rollout_id, status="blocked",
                             halt_reason=f"Planning failed: {type(exc).__name__}: {exc}")
        raise ValueError(f"Rollout planning failed: {exc}") from exc

    if blocked:
        store.update_rollout(rollout_id, status="blocked",
                             halt_reason=f"Policy/validation blocked on: {', '.join(blocked)}")
    return rollout_status(p, rollout_id)


def rollout_status(p: WorkspacePaths, rollout_id: str) -> dict[str, Any]:
    store = PlatformStore(p)
    rollout = store.get_rollout(rollout_id)
    targets = store.list_rollout_targets(rollout_id)
    rollout, targets = annotate_rollout_audit(rollout, targets)
    wave_count = (max((t["wave_index"] for t in targets), default=-1)) + 1
    waves = []
    for index in range(wave_count):
        wave_targets = [t for t in targets if t["wave_index"] == index]
        waves.append({
            "index": index,
            "label": "Canary" if index == 0 else f"Batch {index}",
            "targets": wave_targets,
        })
    counts: dict[str, int] = {}
    for t in targets:
        counts[t["status"]] = counts.get(t["status"], 0) + 1
    rollout["waves"] = waves
    rollout["target_counts"] = counts
    rollout["device_count"] = len(targets)
    from netcode.jobs import approval_required
    rollout["approval_required"] = approval_required()
    if rollout["status"] == "planned" and not rollout.get("approved_by"):
        rollout["intent_review"] = preview(store, rollout["org_id"], [t.get("change_id") for t in targets], rollout_id)
    return rollout


# ── Rollout execution ────────────────────────────────────────────────────────

def approve_rollout(
    p: WorkspacePaths,
    rollout_id: str,
    approved_by: str,
    *,
    approval_mode: str = "two_person",
    operator_ack: bool = False,
    approved_by_user_id: str | None = None,
    permanence: str = "temporary",
    expected_model_digest: str | None = None,
) -> dict[str, Any]:
    store = PlatformStore(p)
    rollout = store.get_rollout(rollout_id)
    if rollout["status"] != "planned":
        raise ValueError(f"Rollout is '{rollout['status']}' — only a planned rollout can be approved.")
    approver = (approved_by or "").strip()
    if not approver:
        raise ValueError("Approver identity is required.")
    requester_user_id = str(rollout.get("created_by_user_id") or "") or None
    self_approval = bool(
        (approved_by_user_id and requester_user_id and approved_by_user_id == requester_user_id)
        or approver == rollout["requested_by"]
    )
    if self_approval and approval_mode != "operator_confirmed":
        raise ValueError("The requester cannot approve their own rollout — a second engineer must approve.")
    if approval_mode == "operator_confirmed" and not operator_ack:
        raise ValueError(
            "Community operator approval requires confirmation that the exact plan, "
            "dry-run sequence, and rollback were reviewed."
        )
    ids = target_ids(store, rollout_id)
    if rollout.get("approved_by"):
        if ids and all(
            (receipt := store.review_receipt(cid)).get("rollout_id") == rollout_id
            and receipt.get("approved_by") == approver and receipt.get("approved_by_user_id") == approved_by_user_id
            and receipt.get("permanence") == permanence
            and (receipt.get("intent_decision") or {}).get("digest") == expected_model_digest for cid in ids
        ):
            return rollout_status(p, rollout_id)
        raise ValueError("The rollout already has a different decision.")
    choice = decision(store, rollout["org_id"], ids, rollout_id, approver, approved_by_user_id,
                      permanence, expected_model_digest)
    if permanence == "permanent":
        approve_change_candidates(NetworkModelRepository(store), org_id=rollout["org_id"],
                                  change_id=next(iter(ids)), approved_by=approver, git_root=p.git_workspace)
    receipts = []
    parent_audit_id = rez_change_id(rollout)
    for target in store.list_rollout_targets(rollout_id):
        if target.get("change_id"):
            change = store.get_change(str(target["change_id"]))
            receipts.append((
                change,
                (
                    f"Approved via {parent_audit_id} by {approver} under the "
                    "Community operator-confirmed policy."
                    if approval_mode == "operator_confirmed"
                    else f"Approved via {parent_audit_id} by {approver}."
                ),
                {
                    "rollout_id": rollout_id,
                    "rez_change_id": parent_audit_id,
                    "approved_by": approver,
                    "approved_by_user_id": approved_by_user_id,
                    "requested_by_user_id": requester_user_id,
                    "approval_mode": approval_mode,
                    "operator_acknowledged": approval_mode == "operator_confirmed",
                    "self_approval": self_approval,
                    **choice,
                },
            ))
    store.approve_rollout(rollout_id, approver, receipts=receipts)
    return rollout_status(p, rollout_id)


def start_rollout(p: WorkspacePaths, rollout_id: str) -> dict[str, Any]:
    from netcode.jobs import approval_required
    store = PlatformStore(p)
    rollout = store.get_rollout(rollout_id)
    if rollout["status"] not in ("planned",):
        raise ValueError(f"Rollout is '{rollout['status']}' — only a planned rollout can start.")
    if approval_required() and not rollout.get("approved_by"):
        raise ValueError("Approval gate: the licensed human-approval policy must be satisfied before this rollout can start.")
    ids = target_ids(store, rollout_id)
    if rollout.get("approved_by"):
        targets = store.list_rollout_targets(rollout_id)
        for target in targets:
            change = store.get_change(target["change_id"])
            receipt = store.review_receipt(change.id)
            if (change.org_id != rollout["org_id"] or change.device_id != target["device_id"]
                    or receipt.get("rollout_id") != rollout_id or receipt.get("approved_by") != rollout["approved_by"]):
                raise ValueError("The fleet no longer matches its reviewed membership.")
        if ids:
            require_current(store, store.get_change(next(iter(ids))))
    with _THREADS_LOCK:
        existing = _ROLLOUT_THREADS.get(rollout_id)
        if existing and existing.is_alive():
            raise ValueError("Rollout is already running.")
        store.update_rollout(rollout_id, status="running")
        thread = threading.Thread(target=_run_rollout_safe, args=(p, rollout_id),
                                  name=f"rollout-{rollout_id[:8]}", daemon=True)
        _ROLLOUT_THREADS[rollout_id] = thread
        thread.start()
    return rollout_status(p, rollout_id)


def request_halt(p: WorkspacePaths, rollout_id: str, reason: str) -> dict[str, Any]:
    # Compare-and-set: only a running rollout can move to halt_requested, so a
    # concurrent terminal write (completed/halted) is never clobbered.
    PlatformStore(p).update_rollout(rollout_id, status="halt_requested",
                                    halt_reason=reason or "Halted by operator.",
                                    expected_status="running")
    return rollout_status(p, rollout_id)


def cancel_rollout(p: WorkspacePaths, rollout_id: str, cancelled_by: str) -> dict[str, Any]:
    """Soft-delete an unexecuted rollout while preserving its audit tombstone."""
    store = PlatformStore(p)
    rollout = store.get_rollout(rollout_id)
    status = str(rollout.get("status") or "").lower()
    if status not in {"planned", "blocked"}:
        raise ValueError(
            f"Rollout is '{status}' — only an unexecuted planned or blocked draft can be deleted. "
            "Executed changes remain immutable for audit."
        )
    actor = (cancelled_by or "netcode-user").strip() or "netcode-user"
    parent_audit_id = rez_change_id(rollout)
    final = store.update_rollout(
        rollout_id,
        status="cancelled",
        halt_reason=f"Draft deleted by {actor} before execution; audit tombstone retained.",
        expected_status=status,
    )
    if final.get("status") != "cancelled":
        raise ValueError("Rollout state changed while deletion was requested; no deletion was performed.")

    for target in store.list_rollout_targets(rollout_id):
        change_id = str(target.get("change_id") or "")
        if change_id:
            store.cancel_queued_jobs_for_change(change_id, f"{parent_audit_id} draft deleted")
            change = store.get_change(change_id)
            store.record_workflow_event(
                change_id,
                "delete_draft",
                change.workflow_state,
                change.workflow_state,
                f"{parent_audit_id} removed from the active work queue by {actor}; no device write occurred.",
                {"rollout_id": rollout_id, "rez_change_id": parent_audit_id, "deleted_by": actor},
            )
            store.update_change(
                change_id,
                "cancelled",
                change.result,
                workflow_state=change.workflow_state,
            )
        store.update_rollout_target(
            rollout_id,
            str(target["device_id"]),
            status="skipped",
            stage="cancelled",
            message="Draft deleted before execution; device was untouched.",
        )
    return rollout_status(p, rollout_id)


def retry_rollout(
    p: WorkspacePaths,
    rollout_id: str,
    *,
    scope: str,
    requested_by: str,
    created_by_user_id: str | None = None,
) -> dict[str, Any]:
    """Create a new governed rollout for failed and optionally untouched targets.

    The original rollout remains immutable. Passed devices are never selected,
    approval is intentionally not inherited, and no execution job is queued.
    """
    if scope not in {"failed", "failed_and_untouched"}:
        raise ValueError("retry scope must be 'failed' or 'failed_and_untouched'.")
    store = PlatformStore(p)
    original = store.get_rollout(rollout_id)
    status = str(original.get("status") or "").lower()
    if status not in {"halted", "blocked"}:
        raise ValueError("Only a halted or blocked rollout can be retried.")

    failed_states = {"failed", "blocked"}
    untouched_states = {"skipped", "pending"}
    allowed = failed_states | (untouched_states if scope == "failed_and_untouched" else set())
    candidates = [
        str(target.get("device_id") or "")
        for target in store.list_rollout_targets(rollout_id)
        if str(target.get("status") or "").lower() in allowed and str(target.get("device_id") or "")
    ]
    if not candidates:
        raise ValueError("No eligible failed or untouched devices remain in this rollout.")

    parent_ref = rez_change_id(original)
    scope_label = "failed and untouched" if scope == "failed_and_untouched" else "failed"
    return plan_fleet_rollout(
        p,
        change_type=str(original.get("change_type") or ""),
        values=dict(original.get("values") or {}),
        device_ids=candidates,
        device_group=None,
        canary_size=1,
        batch_size=max(1, min(int(original.get("batch_size") or 1), max(1, len(candidates) - 1))),
        description=f"Retry {scope_label} targets from {parent_ref}: {original.get('description') or 'fleet rollout'}",
        requested_by=(requested_by or "netcode-user").strip() or "netcode-user",
        org_id=str(original.get("org_id") or DEFAULT_ORG_ID),
        created_by_user_id=created_by_user_id,
        parent_rollout_id=rollout_id,
        retry_scope=scope,
    )


def rollout_failure_handoff(p: WorkspacePaths, rollout_id: str) -> dict[str, Any]:
    """Return or create the read-only Rez handoff for the first failed target."""
    store = PlatformStore(p)
    rollout = store.get_rollout(rollout_id)
    failed = next(
        (
            target for target in store.list_rollout_targets(rollout_id)
            if str(target.get("status") or "").lower() in {"failed", "blocked"}
        ),
        None,
    )
    if not failed:
        raise ValueError("This rollout has no failed target to investigate.")
    change_id = str(failed.get("change_id") or "")
    if not change_id:
        raise ValueError("The failed target has no change record.")
    change = store.get_change(change_id)
    existing = list((change.result or {}).get("diagnostics_handoffs") or [])
    handoff = existing[-1] if existing else attach_verification_handoff(
        store,
        change_id=change_id,
        device_id=str(failed.get("device_id") or ""),
        check=f"fleet_{str(failed.get('stage') or 'execution').replace('-', '_')}",
        expected="The planned change passes its safety stage and verification checks.",
        actual=str(failed.get("message") or "Fleet execution failed."),
        verification={
            "ok": False,
            "status": "fail",
            "stage": str(failed.get("stage") or "execution"),
            "message": str(failed.get("message") or "Fleet execution failed."),
        },
        intent_path=str(failed.get("intent_path") or ""),
    )
    if not handoff:
        raise ValueError("Unable to build a diagnostics handoff for the failed target.")
    return {
        "ok": True,
        "rollout_id": rollout_id,
        "rez_change_id": rez_change_id(rollout),
        "failed_device": failed.get("device_id"),
        "change_id": change_id,
        "handoff": handoff,
        "question": handoff.get("question"),
        "read_only": True,
    }


def reconcile_rollouts_on_startup(p: WorkspacePaths) -> int:
    """The orchestrator thread dies with the process. Any rollout still marked
    running/halt_requested after a restart is unowned: fail it closed — mark it
    halted, skip untouched targets, and cancel still-queued jobs so a runner can
    never execute them later."""
    store = PlatformStore(p)
    orphans = store.list_rollouts_in_status(("running", "halt_requested"))
    for rollout in orphans:
        rollout_id = str(rollout["id"])
        for target in store.list_rollout_targets(rollout_id):
            if target.get("change_id"):
                store.cancel_queued_jobs_for_change(
                    str(target["change_id"]), "control plane restarted mid-rollout (fail-closed)")
            if target["status"] in ("pending", "running"):
                store.update_rollout_target(
                    rollout_id, target["device_id"], status="failed" if target["status"] == "running" else "skipped",
                    message="Control plane restarted mid-rollout; fail-closed. Re-plan to continue.")
        store.update_rollout(rollout_id, status="halted",
                             halt_reason="Control plane restarted mid-rollout; halted fail-closed.")
    return len(orphans)


def _run_rollout_safe(p: WorkspacePaths, rollout_id: str) -> None:
    try:
        _run_rollout(p, rollout_id)
    except Exception:  # noqa: BLE001 — a crashed orchestrator must read as halted, not running forever
        try:
            store = PlatformStore(p)
            current = store.get_rollout(rollout_id)
            if current["status"] == "completed":
                # Device outcomes are final. Reconcile only the baseline, not the devices.
                from netcode.network_model_lifecycle import reconcile_intent
                reconcile_intent(store)
                return
            # Resource: bound the existing orchestrator error summary to its last two frames.
            store.update_rollout(rollout_id, status="halted", expected_status=current["status"],
                                 halt_reason=f"Orchestrator error: {traceback.format_exc(limit=2)}")
        except Exception:  # noqa: BLE001 — nothing left to do; reconcile-on-startup will catch it
            pass


def _halt_requested(store: PlatformStore, rollout_id: str) -> bool:
    return store.get_rollout(rollout_id)["status"] == "halt_requested"


def _skip_remaining(store: PlatformStore, rollout_id: str) -> None:
    for t in store.list_rollout_targets(rollout_id):
        if t["status"] in ("pending",):
            store.update_rollout_target(rollout_id, t["device_id"], status="skipped",
                                        message="Skipped: rollout halted before this device was touched.")


def _run_rollout(p: WorkspacePaths, rollout_id: str) -> None:
    """Execute waves in order; inside a wave, devices run sequentially (the
    runner executes one job at a time anyway). First failure halts everything
    that has not started — that is the auto-halt contract."""
    store = PlatformStore(p)
    targets = store.list_rollout_targets(rollout_id)
    wave_count = (max((t["wave_index"] for t in targets), default=-1)) + 1

    for wave_index in range(wave_count):
        store.update_rollout(rollout_id, current_wave=wave_index)
        wave = [t for t in targets if t["wave_index"] == wave_index]
        for target in wave:
            if _halt_requested(store, rollout_id):
                store.update_rollout(rollout_id, status="halted")
                _skip_remaining(store, rollout_id)
                return
            ok = _run_device(p, store, rollout_id, target)
            if not ok:
                failed_device = target["device_id"]
                wave_label = "canary" if wave_index == 0 else f"batch {wave_index}"
                store.update_rollout(
                    rollout_id, status="halted",
                    halt_reason=f"Auto-halt: {failed_device} failed in the {wave_label} wave. "
                                f"No further devices were touched.",
                )
                _skip_remaining(store, rollout_id)
                return
    # Compare-and-set: a halt requested after the last device finished must win
    # over 'completed' (the operator asked to stop; say so honestly).
    final = store.update_rollout(rollout_id, status="completed", expected_status="running")
    if final["status"] == "halt_requested":
        store.update_rollout(rollout_id, status="halted")
    elif final["status"] == "completed" and targets:
        cid = next(iter(targets))["change_id"]
        if consent(store, cid):
            activate_change_candidates(NetworkModelRepository(store), store, org_id=final["org_id"],
                                       change_id=cid, actor="fleet-verifier", git_root=p.git_workspace)


def _run_device(p: WorkspacePaths, store: PlatformStore, rollout_id: str, target: dict[str, Any]) -> bool:
    """dry-run -> apply -> verify for one device. Any failure returns False."""
    device_id = target["device_id"]
    change_id = target["change_id"]
    intent_path = Path(target["intent_path"])
    store.update_rollout_target(rollout_id, device_id, status="running", stage="dry-run",
                                message="Dry-run proof on the device.")

    for action in ("dry-run", "apply"):
        if action == "apply":
            _inherit_rollout_approval(store, rollout_id, change_id)
        store.update_rollout_target(rollout_id, device_id, stage=action)
        ok, message = _lab_action_and_wait(p, store, intent_path, action, device_id, change_id)
        if not ok:
            store.update_rollout_target(rollout_id, device_id, status="failed", stage=action, message=message)
            attach_verification_handoff(
                store,
                change_id=change_id,
                device_id=device_id,
                check=f"fleet_{action.replace('-', '_')}",
                expected=(
                    "The planned commands pass dry-run validation without a production write."
                    if action == "dry-run"
                    else "The approved commands apply successfully before post-change verification."
                ),
                actual=message,
                verification={"ok": False, "status": "fail", "stage": action, "message": message},
                intent_path=str(intent_path),
            )
            return False

    store.update_rollout_target(rollout_id, device_id, stage="verify")
    ok, message = _verify_device(p, store, intent_path, device_id, change_id, rollout_id)
    if not ok:
        store.update_rollout_target(rollout_id, device_id, status="failed", stage="verify", message=message)
        return False
    store.update_rollout_target(rollout_id, device_id, status="passed", stage="done",
                                message="Applied and verified on the device.")
    return True


def _inherit_rollout_approval(store: PlatformStore, rollout_id: str, change_id: str) -> None:
    """A rollout is approved once, up front; each per-device change inherits that
    approval right before its apply (the change reaches dry_run_passed first, so
    the approved state must be stamped after the dry-run, not at approval time)."""
    from netcode.jobs import approval_required
    if not approval_required():
        return
    rollout = store.get_rollout(rollout_id)
    parent_audit_id = rez_change_id(rollout)
    approver = rollout.get("approved_by")
    if not approver:
        return  # start_rollout blocks unapproved rollouts; fail-closed at jobs gate anyway
    change = store.get_change(change_id)
    if change.workflow_state == "dry_run_passed":
        store.record_workflow_event(
            change_id, "approve", change.workflow_state, "approved",
            f"Apply authorized by {parent_audit_id} approval ({approver}).",
            {**store.review_receipt(change_id), "rollout_id": rollout_id,
             "rez_change_id": parent_audit_id, "approved_by": approver},
        )


def _lab_action_and_wait(
    p: WorkspacePaths, store: PlatformStore, intent_path: Path,
    action: str, device_id: str, change_id: str,
) -> tuple[bool, str]:
    change = store.get_change(change_id)
    outcome = JobRunner(p, store=store).run_lab_action(
        intent_path,
        action,
        device_id,
        change_id,
        org_id=change.org_id,
    )
    if not outcome.get("queued"):
        result = outcome.get("result") or {}
        return bool(outcome.get("ok")), str(result.get("message") or result.get("error") or "")
    job = outcome.get("job") or {}
    job_id = str(job.get("id"))
    deadline = time.monotonic() + JOB_WAIT_SECONDS
    while time.monotonic() < deadline:
        current = store.get_job(job_id)
        if current.status in TERMINAL_JOB_STATUSES:
            result = current.result or {}
            return current.status == "completed", str(result.get("message") or current.message or "")
        time.sleep(JOB_POLL_SECONDS)
    # Fail-closed on timeout: cancel the job while it is still queued so an
    # offline runner can never claim it later and apply config AFTER the halt
    # (zombie apply). If the runner already claimed it, say so honestly.
    cancelled = store.cancel_queued_jobs_for_change(
        change_id, f"rollout deadline: {action} exceeded {JOB_WAIT_SECONDS}s")
    if cancelled:
        return False, f"{action} timed out after {JOB_WAIT_SECONDS}s; queued job cancelled (fail-closed)."
    return False, (f"{action} timed out after {JOB_WAIT_SECONDS}s while RUNNING on the runner — "
                   f"the device may still receive it; check job {job_id[:8]} before retrying.")


def _verify_device(
    p: WorkspacePaths, store: PlatformStore, intent_path: Path, device_id: str, change_id: str,
    rollout_id: str | None = None,
) -> tuple[bool, str]:
    org_id = store.get_change(change_id).org_id
    if execution_mode() == "runner":
        payload = {"intent_yaml": intent_path.read_text(encoding="utf-8"),
                   "device_id": device_id, "present": True}
        result = _read_and_wait(
            store,
            org_id,
            "verify",
            payload,
            change_id=change_id,
            device_id=device_id,
        )
    else:
        from netcode.lab import AristaEOSLabAdapter  # local mode only (tests/lab-first)
        inventory = Inventory(configured_inventory_path(p))
        device = inventory.by_id.get(device_id)
        if not device:
            return False, f"Unknown device {device_id}"
        adapter = AristaEOSLabAdapter(device)
        try:
            adapter.connect()
            verification = adapter.verify_intent(load_intent(intent_path), present=True)
            result = {"ok": verification.status == "pass",
                      "message": getattr(verification, "message", "")}
        except Exception as exc:  # noqa: BLE001
            result = {"ok": False, "message": f"{type(exc).__name__}: {exc}"}
        finally:
            try:
                adapter.disconnect()
            except Exception:  # noqa: BLE001
                pass
    ok = bool(result.get("ok"))
    message = str(result.get("message") or result.get("error") or ("verified" if ok else "verification failed"))
    audit_evidence: dict[str, Any] = {"verify": result}
    if consent(store, change_id):
        applied = store.get_change(change_id)
        stamp = require_current(store, applied)
        proof = result.get("verification") or result
        ok = (result.get("ok") is True and proof.get("ok", True) is True
              and proof.get("status", "pass") == "pass" and not proof.get("quarantined")
              and not result.get("quarantined") and applied.device_id == device_id
              and (execution_mode() != "runner" or result.get("device_id") == device_id))
        audit_evidence.update(ok=ok, intent_digest=stamp["digest"], apply_job_id=applied.last_job_id,
                              read_job_id=result.get("_job_id"))
    if rollout_id:
        rollout = store.get_rollout(rollout_id)
        audit_evidence.update({"rollout_id": rollout_id, "rez_change_id": rez_change_id(rollout)})
    store.record_workflow_event(
        change_id, "fleet_verify",
        store.get_change(change_id).workflow_state, store.get_change(change_id).workflow_state,
        f"[fleet] verify on {device_id}: {'pass' if ok else 'fail'} — {message}",
        audit_evidence,
    )
    verification = dict(result.get("verification") or result)
    verification.setdefault("ok", ok)
    attach_verification_handoff(
        store,
        change_id=change_id,
        device_id=device_id,
        check="fleet_verify",
        verification=verification,
        actual=message,
        intent_path=str(intent_path),
    )
    return ok, message


def _read_and_wait(
    store: PlatformStore,
    org_id: str,
    action: str,
    payload: dict[str, Any],
    *,
    change_id: str | None = None,
    device_id: str = "",
) -> dict[str, Any]:
    assigned = None
    pool = runner_pool()
    if change_id and action == "verify":
        try:
            change = store.get_change(change_id)
            if change.org_id != org_id or (change.device_id and change.device_id != device_id):
                return {"ok": False, "error": "Verification does not match the reviewed device."}
            assigned = verification_target(store, change, payload)
            if consent(store, change_id) and (
                not assigned or not change.last_job_id or store.get_job(change.last_job_id).claimed_by != assigned
            ):
                return {"ok": False, "error": "Verification does not match the permanent change receipt."}
            if assigned:
                connector = store.get_runner(assigned)
                if connector.org_id != org_id:
                    return {"ok": False, "error": "Verification does not match the reviewed connector."}
                pool = connector.pool
        except ValueError as exc:
            return {"ok": False, "error": str(exc)}
    job = store.create_read_job(
        org_id,
        pool,
        action,
        payload,
        target_runner_id=assigned,
        change_id=change_id or "__read__",
    )
    if change_id:
        store.record_execution_event(
            event_id=str(uuid.uuid4()),
            job_id=job.id,
            change_id=change_id,
            org_id=org_id,
            device_id=device_id,
            phase=action,
            stage="queued",
            status="queued",
            message="Queued live verification on the runner.",
            sequence=0,
        )
    deadline = time.monotonic() + READ_WAIT_SECONDS
    while time.monotonic() < deadline:
        current = store.get_job(job.id)
        if current.status in TERMINAL_JOB_STATUSES:
            result = current.result or {"ok": current.status == "completed", "message": current.message}
            if change_id and action == "verify" and consent(store, change_id):
                return {**result, "_job_id": current.id}
            return result
        time.sleep(0.5)
    store.cancel_job_if_queued(job.id, f"read deadline: {action} exceeded {READ_WAIT_SECONDS}s")
    return {"ok": False, "error": f"No runner completed the {action} read within {READ_WAIT_SECONDS}s."}


# ── Fleet drift sweep ────────────────────────────────────────────────────────

def start_fleet_drift(p: WorkspacePaths, org_id: str, load_intent_fn: Callable[[Path], Any]) -> dict[str, Any]:
    with _DRIFT_LOCK:
        state = _DRIFT_STATES.setdefault(org_id, _empty_drift_state())
        if state["status"] == "running":
            return json.loads(json.dumps(state))
        inventory = Inventory(configured_inventory_path(p))
        device_ids = list(inventory.by_id)
        state.update({"status": "running", "started_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                      "finished_at": None, "progress": {"done": 0, "total": len(device_ids)},
                      "devices": [], "report_path": None})
    thread = threading.Thread(target=_fleet_drift_sweep_safe, args=(p, org_id, device_ids, load_intent_fn),
                              name=f"fleet-drift-{org_id[:8]}", daemon=True)
    thread.start()
    return fleet_drift_snapshot(org_id)


def fleet_drift_snapshot(org_id: str) -> dict[str, Any]:
    with _DRIFT_LOCK:
        return json.loads(json.dumps(_DRIFT_STATES.get(org_id) or _empty_drift_state()))


def _fleet_drift_sweep_safe(p: WorkspacePaths, org_id: str, device_ids: list[str],
                            load_intent_fn: Callable[[Path], Any]) -> None:
    try:
        _fleet_drift_sweep(p, org_id, device_ids, load_intent_fn)
    except Exception as exc:  # noqa: BLE001 — a crashed sweep must never read as 'running' forever
        with _DRIFT_LOCK:
            state = _DRIFT_STATES.setdefault(org_id, _empty_drift_state())
            state.update({"status": "failed", "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                          "error": f"{type(exc).__name__}: {exc}"})


def _fleet_drift_sweep(p: WorkspacePaths, org_id: str, device_ids: list[str],
                       load_intent_fn: Callable[[Path], Any]) -> None:
    store = PlatformStore(p)
    all_changes = [record_to_dict(c) for c in store.list_changes(limit=500, org_id=org_id)]
    results: list[dict[str, Any]] = []
    for device_id in device_ids:
        device_changes = [c for c in all_changes if c.get("device_id") == device_id]
        expected = aggregate_device_vlans(device_changes, load_intent_fn)
        try:
            if execution_mode() == "runner":
                report = _read_and_wait(store, org_id, "device_drift",
                                        {"device_id": device_id, "expected": expected})
            else:
                from netcode.adapters.registry import AdapterRegistry
                from netcode.drift import device_drift_from_state
                inventory = Inventory(configured_inventory_path(p))
                device = inventory.by_id.get(device_id)
                state = AdapterRegistry().rez.collect_device_state(device) if device else {"ok": False}
                report = device_drift_from_state(expected, state, device_id)
        except Exception as exc:  # noqa: BLE001
            report = {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
        entry = {
            "device_id": device_id,
            "status": _drift_status(report, expected),
            "expected_count": len(expected),
            "message": str(report.get("message") or report.get("error") or ""),
            "detail": report,
        }
        results.append(entry)
        with _DRIFT_LOCK:
            org_state = _DRIFT_STATES.setdefault(org_id, _empty_drift_state())
            org_state["progress"]["done"] += 1
            org_state["devices"] = list(results)
    report_path = p.reports / f"fleet-drift-{time.strftime('%Y%m%d-%H%M%S')}.json"
    try:
        report_path.parent.mkdir(parents=True, exist_ok=True)
        report_path.write_text(json.dumps({"org_id": org_id, "devices": results}, indent=2, default=str),
                               encoding="utf-8")
    except Exception:  # noqa: BLE001
        report_path = None  # type: ignore[assignment]
    with _DRIFT_LOCK:
        org_state = _DRIFT_STATES.setdefault(org_id, _empty_drift_state())
        org_state.update({"status": "done", "finished_at": time.strftime("%Y-%m-%dT%H:%M:%S"),
                          "report_path": str(report_path) if report_path else None})


def _drift_status(report: dict[str, Any], expected: list[dict[str, Any]]) -> str:
    """Collapse a device_drift_from_state report to one fleet-dashboard word."""
    status = str(report.get("status") or "")
    if report.get("error") or status == "unknown":
        return "unreachable"
    if not expected:
        return "no_baseline"
    return status or "unreachable"


# ── Closed loop: drift finding -> remediation rollout ───────────────────────

def create_remediation_rollouts(
    p: WorkspacePaths, org_id: str, requested_by: str,
    created_by_user_id: str | None = None,
    canary_size: int = 1, batch_size: int = 3,
) -> list[dict[str, Any]]:
    """Turn the latest drift sweep's findings into governed remediation plans:
    one rollout per violated intent, targeting ONLY the devices that drifted
    from it. The rollout then runs the full spine (plan/policy/dry-run/apply/
    verify) — remediation is never a blind push."""
    snapshot = fleet_drift_snapshot(org_id)
    if snapshot["status"] not in ("done",):
        raise ValueError("Run a fleet drift sweep first — remediation plans are built from its findings.")
    missing: dict[tuple[int, str], list[str]] = {}
    for device in snapshot.get("devices", []):
        if device.get("status") != "drifted":
            continue
        for vlan in (device.get("detail") or {}).get("vlans", []):
            if vlan.get("status") == "drifted":
                key = (int(vlan["vlan_id"]), str(vlan.get("name") or f"VLAN_{vlan['vlan_id']}"))
                missing.setdefault(key, []).append(str(device["device_id"]))
    if not missing:
        raise ValueError("No drifted intents in the last sweep — nothing to remediate.")
    rollouts = []
    for (vlan_id, name), device_ids in sorted(missing.items()):
        rollouts.append(plan_fleet_rollout(
            p, change_type="add_vlan", values={"vlan_id": vlan_id, "name": name},
            device_ids=sorted(set(device_ids)), device_group=None,
            canary_size=min(canary_size, len(set(device_ids))), batch_size=batch_size,
            description=f"Remediation: restore VLAN {vlan_id} ({name}) on {len(set(device_ids))} drifted device(s)",
            requested_by=requested_by, org_id=org_id, created_by_user_id=created_by_user_id,
        ))
    return rollouts


# ── Continuous drift watch ───────────────────────────────────────────────────

_WATCH_LOCK = threading.Lock()
_WATCH_STATE: dict[str, dict[str, Any]] = {}  # org_id -> {minutes, thread, stop}


def set_drift_watch(p: WorkspacePaths, org_id: str, minutes: int,
                    load_intent_fn: Callable[[Path], Any]) -> dict[str, Any]:
    """Enable/disable the periodic fleet sweep for an org. minutes=0 turns it off."""
    with _WATCH_LOCK:
        current = _WATCH_STATE.get(org_id)
        if current:
            current["stop"].set()
            _WATCH_STATE.pop(org_id, None)
        if minutes > 0:
            stop = threading.Event()
            thread = threading.Thread(
                target=_drift_watch_loop, args=(p, org_id, minutes, stop, load_intent_fn),
                name=f"drift-watch-{org_id[:8]}", daemon=True)
            _WATCH_STATE[org_id] = {"minutes": minutes, "thread": thread, "stop": stop}
            thread.start()
    return drift_watch_status(org_id)


def drift_watch_status(org_id: str) -> dict[str, Any]:
    with _WATCH_LOCK:
        state = _WATCH_STATE.get(org_id)
        return {"enabled": bool(state), "minutes": state["minutes"] if state else 0}


def _drift_watch_loop(p: WorkspacePaths, org_id: str, minutes: int,
                      stop: threading.Event, load_intent_fn: Callable[[Path], Any]) -> None:
    # Sweep immediately, then every interval until stopped.
    while not stop.is_set():
        try:
            start_fleet_drift(p, org_id, load_intent_fn)
        except Exception:  # noqa: BLE001 — the watch itself must never die
            pass
        if stop.wait(timeout=minutes * 60):
            return
