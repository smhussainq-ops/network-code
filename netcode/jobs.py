"""Synchronous job runner with durable state.

The interface is job-shaped now so it can be moved behind a queue/worker pool
without changing the API/UI contract later. Phase 0 SaaS split: with
NETCODE_EXECUTION=runner, lab actions are gate-checked here (the cloud gate)
and then QUEUED for an on-prem runner instead of executed locally.
"""

from __future__ import annotations

import os
import uuid
from pathlib import Path

import yaml

from netcode.inventory import Inventory
from netcode.adapters.registry import AdapterRegistry
from netcode.firewall_managers import ManagerJobRequest, WRITE_ACTIONS
from netcode.entitlements import require_production_writes
from netcode.lab import run_arista_end_to_end, run_lab_action
from netcode.models import load_intent, load_intent_data
from netcode.network_model import NetworkModelError
from netcode.network_model_lifecycle import (
    assert_change_model_rollback_is_current,
    rollback_change_candidates,
)
from netcode.network_model_store import NetworkModelRepository
from netcode.paths import WorkspacePaths
from netcode.rendering import render_intent
from netcode.store import DEFAULT_ORG_ID, ChangeRecord, PlatformStore, record_to_dict
from netcode.ui_config import configured_inventory_path, configured_policy_path
from netcode.workflow import require_action_allowed, state_after_lab_action
from netcode.yamlio import read_yaml


def execution_mode() -> str:
    """'local' (default): execute lab actions in-process. 'runner': queue for an on-prem runner."""
    return os.environ.get("NETCODE_EXECUTION", "local").strip().lower() or "local"


def approval_required() -> bool:
    """Apply requires recorded human approval. Explicit env wins; otherwise
    approval is on exactly when auth is on (identities exist to tell requester
    from approver and enforce the licensed policy). Solo/local mode stays frictionless."""
    raw = os.environ.get("NETCODE_REQUIRE_APPROVAL", "").strip().lower()
    if raw in ("1", "true", "yes", "on"):
        return True
    if raw in ("0", "false", "no", "off"):
        return False
    from netcode.auth import auth_enabled
    return auth_enabled()


def intrinsic_approval_required(intent_path: Path) -> bool:
    """Machine-sourced drafts carry their own approval gate, independent of env."""
    try:
        intent = read_yaml(intent_path)
    except Exception:
        return False
    metadata = intent.get("metadata") if isinstance(intent, dict) else {}
    if not isinstance(metadata, dict):
        return False
    return bool(metadata.get("human_approval_required")) or str(metadata.get("source") or "").strip().lower() == "rez_rca"


def runner_pool() -> str:
    return os.environ.get("NETCODE_RUNNER_POOL", "store-lab").strip() or "store-lab"


def reviewed_target(change: ChangeRecord, org_id: str, intent_path: Path, device_id: str | None) -> str | None:
    if change.org_id != org_id:
        raise ValueError("Change does not belong to the requesting organization")
    if Path(change.intent_path).resolve() != intent_path.resolve():
        raise ValueError("Intent path differs from the reviewed change.")
    if device_id and device_id != change.device_id:
        raise ValueError("Target device differs from the reviewed change.")
    return change.device_id


def verification_target(store: PlatformStore, change: ChangeRecord, payload: dict) -> str | None:
    """Keep standalone prechecks usable. After a push, verify the exact applied plan."""
    applied = store.latest_change_job(change.org_id, change.id, "lab_apply")
    if applied is None:
        return None
    prior = applied.payload or {}
    if (applied.status != "completed" or not applied.signature or not applied.claimed_by
            or prior.get("intent_yaml") != payload.get("intent_yaml")):
        raise ValueError("Cannot verify a different plan or an incomplete apply.")
    device = prior.get("device")
    if not isinstance(device, dict) or not device.get("id"):
        raise ValueError("The applied device could not be established.")
    payload["applied_device"] = device
    payload["device_id"] = device["id"]
    return applied.claimed_by


class JobRunner:
    def __init__(self, paths: WorkspacePaths, store: PlatformStore | None = None):
        self.paths = paths
        self.store = store or PlatformStore(paths)

    def run_full_arista(
        self,
        intent_path: Path,
        device_id: str | None,
        apply: bool = True,
        *,
        org_id: str = DEFAULT_ORG_ID,
    ) -> dict[str, object]:
        if apply:
            raise PermissionError(
                "Direct full-run apply is retired. Use the governed draft, "
                "dry-run, human approval, and apply workflow."
            )
        change = self.store.create_change(intent_path, device_id, org_id=org_id)
        job = self.store.create_job(change.id, "arista_full_run")
        self.store.update_job(job.id, "running", "Running static validation and Arista lab phases")
        try:
            result = run_arista_end_to_end(self.paths, intent_path, device_id, apply=apply)
            result_payload = result.model_dump()
            status = "completed" if result.status == "pass" else "failed"
            self.store.update_change(change.id, status, result_payload)
            final_job = self.store.update_job(job.id, status, f"Full run {result.status}", result_payload)
            return {
                "ok": result.status == "pass",
                "change": record_to_dict(self.store.get_change(change.id)),
                "job": record_to_dict(final_job),
                "result": result_payload,
            }
        except Exception as exc:
            error = {"error": f"{type(exc).__name__}: {exc}"}
            self.store.update_change(change.id, "failed", error)
            final_job = self.store.update_job(job.id, "failed", str(exc), error)
            return {
                "ok": False,
                "change": record_to_dict(self.store.get_change(change.id)),
                "job": record_to_dict(final_job),
                "result": error,
            }

    def run_lab_action(
        self,
        intent_path: Path,
        action: str,
        device_id: str | None,
        change_id: str | None = None,
        *,
        org_id: str = DEFAULT_ORG_ID,
    ) -> dict[str, object]:
        change = (
            self.store.get_change(change_id)
            if change_id
            else self.store.get_or_create_change(intent_path, device_id, org_id=org_id)
        )
        device_id = reviewed_target(change, org_id, intent_path, device_id)
        if action in {"apply", "rollback"}:
            require_production_writes(org_id=change.org_id)
        intrinsic_gate = intrinsic_approval_required(intent_path)
        needs_approval = approval_required() or intrinsic_gate
        if action == "apply" and needs_approval and change.workflow_state != "approved":
            message = "Approval gate: the licensed human-approval policy must be satisfied before apply."
            self.store.record_workflow_event(change.id, "apply", change.workflow_state, change.workflow_state,
                                             message, {"blocked": True, "approval_required": True, "intrinsic_approval_required": intrinsic_gate})
            return {
                "ok": False,
                "change": record_to_dict(self.store.get_change(change.id)),
                "job": None,
                "result": {"status": "fail", "message": message,
                           "workflow_state": change.workflow_state, "approval_required": True},
            }
        try:
            require_action_allowed(change.workflow_state, action)
            if action == "rollback":
                assert_change_model_rollback_is_current(
                    NetworkModelRepository(self.store),
                    org_id=change.org_id,
                    change_id=change.id,
                )
        except Exception as exc:
            blocked = {"status": "fail", "message": str(exc), "workflow_state": change.workflow_state}
            self.store.record_workflow_event(
                change.id,
                action,
                change.workflow_state,
                "blocked",
                str(exc),
                {"blocked": True, "action": action},
            )
            self.store.update_change(change.id, "blocked", blocked, workflow_state="blocked")
            return {
                "ok": False,
                "change": record_to_dict(self.store.get_change(change.id)),
                "job": None,
                "result": blocked,
            }

        if execution_mode() == "runner":
            payload, pool, target_runner_id = self._runner_job_spec(
                intent_path,
                action,
                device_id,
                change.id,
                change.org_id,
            )
            job = self.store.queue_job(
                change.id,
                f"lab_{action}",
                pool,
                payload,
                target_runner_id=target_runner_id,
                retry_terminal=action in {"dry-run", "verify"},
            )
            self.store.record_execution_event(
                event_id=str(uuid.uuid4()),
                job_id=job.id,
                change_id=change.id,
                org_id=change.org_id,
                device_id=str(device_id or ""),
                phase=action,
                stage="queued",
                status="queued",
                message=f"Queued for runner pool {pool}.",
                sequence=0,
            )
            self.store.record_workflow_event(
                change.id,
                action,
                change.workflow_state,
                change.workflow_state,
                f"Queued lab {action} for runner pool '{pool}'.",
                {"job_id": job.id, "queued": True, "pool": pool},
            )
            return {
                "ok": True,
                "queued": True,
                "change": record_to_dict(self.store.get_change(change.id)),
                "job": record_to_dict(job),
                "result": {
                    "status": "queued",
                    "message": f"Queued for runner pool '{pool}'. The on-prem runner executes it and reports back with signed evidence.",
                },
            }

        job = self.store.create_job(change.id, f"lab_{action}")
        self.store.update_job(job.id, "running", f"Running lab {action}")
        try:
            intent = load_intent(intent_path)
            operation_context = self._operation_context(
                change_id=change.id,
                org_id=change.org_id,
                action=action,
                change_type=intent.change_type,
            )
            if operation_context:
                result = run_lab_action(
                    self.paths,
                    intent_path,
                    action,  # type: ignore[arg-type]
                    device_id,
                    operation_context=operation_context,
                )
            else:
                result = run_lab_action(
                    self.paths,
                    intent_path,
                    action,  # type: ignore[arg-type]
                    device_id,
                )
            status = "completed" if result.get("status") == "pass" else "failed"
            workflow = state_after_lab_action(action, result.get("status") == "pass")
            self.store.update_change(change.id, status, result, workflow_state=workflow.state)
            self.store.record_workflow_event(
                change.id,
                action,
                change.workflow_state,
                workflow.state,
                str(result.get("message", "")),
                {"job_id": job.id, "status": status},
            )
            model_error = ""
            if action == "rollback" and status == "completed":
                try:
                    model_rollbacks = rollback_change_candidates(
                        NetworkModelRepository(self.store),
                        self.store,
                        org_id=change.org_id,
                        change_id=change.id,
                        actor="local-executor",
                        git_root=self.paths.git_workspace,
                    )
                    result = dict(result)
                    result["network_model_rollback"] = {
                        "ok": True,
                        "revisions": [
                            item["revision"]["revision_id"] for item in model_rollbacks
                        ],
                    }
                    self.store.update_change(
                        change.id,
                        status,
                        result,
                        workflow_state=workflow.state,
                    )
                    self.store.record_workflow_event(
                        change.id,
                        "network_model_rollback",
                        workflow.state,
                        workflow.state,
                        "Verified device rollback restored the linked Network Model parent.",
                        result["network_model_rollback"],
                    )
                except (KeyError, NetworkModelError, ValueError) as exc:
                    model_error = str(exc)
                    result = dict(result)
                    result["network_model_rollback"] = {"ok": False, "error": model_error}
                    self.store.update_change(
                        change.id,
                        "blocked",
                        result,
                        workflow_state=workflow.state,
                    )
                    self.store.record_workflow_event(
                        change.id,
                        "network_model_rollback",
                        workflow.state,
                        workflow.state,
                        "Device rollback passed, but the Network Model checkpoint failed.",
                        result["network_model_rollback"],
                    )
            final_job = self.store.update_job(job.id, status, str(result.get("message", "")), result)
            return {
                "ok": result.get("status") == "pass" and not model_error,
                "change": record_to_dict(self.store.get_change(change.id)),
                "job": record_to_dict(final_job),
                "result": result,
            }
        except Exception as exc:
            error = {"error": f"{type(exc).__name__}: {exc}"}
            self.store.update_change(change.id, "failed", error, workflow_state="failed")
            self.store.record_workflow_event(change.id, action, change.workflow_state, "failed", str(exc), error)
            final_job = self.store.update_job(job.id, "failed", str(exc), error)
            return {
                "ok": False,
                "change": record_to_dict(self.store.get_change(change.id)),
                "job": record_to_dict(final_job),
                "result": error,
            }

    def queue_manager_action(self, change_id: str, request_data: dict[str, object]) -> dict[str, object]:
        """Queue one manager lifecycle action to the manager's assigned runner.

        Approval is verified against the durable workflow event, not trusted from
        a browser-supplied boolean. The runner repeats the check locally.
        """
        request = ManagerJobRequest.model_validate(request_data)
        change = self.store.get_change(change_id)
        if request.change_id != change.id:
            raise ValueError("manager request change_id does not match the durable change record")
        events = self.store.list_workflow_events(change.id)
        approvals = [event for event in events if event.action in {"approve", "approve_manager", "approve_rollback"}]
        if request.action in WRITE_ACTIONS:
            require_production_writes(org_id=change.org_id)
            if not approvals:
                raise ValueError("manager write is blocked: no durable human approval event exists")
            approval_evidence = dict(approvals[-1].evidence or {})
            approved_by = str(approval_evidence.get("approved_by") or "")
            if approved_by != str(request.approval.approved_by or ""):
                raise ValueError("manager write approval does not match the durable workflow event")
            if str(approval_evidence.get("approval_mode") or "two_person") != request.approval.approval_mode:
                raise ValueError("manager write approval policy does not match the durable workflow event")
            if bool(approval_evidence.get("operator_acknowledged")) != request.approval.operator_acknowledged:
                raise ValueError("manager write acknowledgement does not match the durable workflow event")
            if str(approval_evidence.get("approved_by_user_id") or "") != str(
                request.approval.approved_by_user_id or ""
            ):
                raise ValueError("manager write approval identity does not match the durable workflow event")
            if change.workflow_state != "approved" and request.action not in {"discard", "unlock"}:
                raise ValueError(f"manager {request.action} is blocked in workflow state {change.workflow_state}")
        elif change.workflow_state not in {
            "validated", "dry_run_passed", "approved", "rollback_available", "failed", "blocked"
        }:
            raise ValueError(f"manager {request.action} is blocked in workflow state {change.workflow_state}")

        manager = self.store.resolve_device(change.org_id, request.manager_id)
        if manager is None:
            raise ValueError(f"manager {request.manager_id} is not in the runner device catalog")
        target = self.store.resolve_device(change.org_id, request.ownership.device_id)
        if target is None:
            raise ValueError(f"managed firewall {request.ownership.device_id} is not in the runner device catalog")
        if target.get("management") != request.ownership.public_dict():
            raise ValueError("catalog manager ownership does not match the reviewed manager plan")
        if manager["runner_id"] != target["runner_id"]:
            raise ValueError("manager and managed firewall must resolve to the same runner trust boundary")

        job = self.store.queue_job(
            change.id,
            f"manager_{request.action}",
            str(manager["runner_pool"]),
            request.model_dump(mode="json"),
            target_runner_id=str(manager["runner_id"]),
        )
        self.store.record_workflow_event(
            change.id,
            f"manager_{request.action}",
            change.workflow_state,
            change.workflow_state,
            f"Queued {request.ownership.manager_type} {request.action} on runner {manager['runner_id']}.",
            {"job_id": job.id, "manager_id": request.manager_id, "operation_id": request.operation_id},
        )
        return {
            "ok": True,
            "queued": True,
            "change": record_to_dict(self.store.get_change(change.id)),
            "job": record_to_dict(job),
            "result": {
                "status": "queued",
                "manager_id": request.manager_id,
                "action": request.action,
                "operation_id": request.operation_id,
            },
        }

    def _reviewed_state_from_job(self, change_id: str, action: str, org_id: str) -> dict[str, object] | None:
        job = self.store.latest_change_job(org_id, change_id, f"lab_{action}")
        if not job or job.status != "completed" or not isinstance(job.result, dict):
            return None
        evidence = job.result.get("evidence")
        state = evidence.get("rollback_state") if isinstance(evidence, dict) else None
        return dict(state) if isinstance(state, dict) else None

    def _ntp_state_from_job(self, change_id: str, action: str, org_id: str) -> dict[str, object] | None:
        """Compatibility wrapper for existing NTP workflow callers/tests."""
        return self._reviewed_state_from_job(change_id, action, org_id)

    def _operation_context(
        self,
        *,
        change_id: str,
        org_id: str,
        action: str,
        change_type: str,
    ) -> dict[str, object]:
        if change_type not in {"ntp_standardize", "custom_config", "acl_rule"}:
            return {}
        source_action = (
            "dry-run"
            if action == "apply"
            else "apply"
            if action == "rollback" and change_type in {"ntp_standardize", "acl_rule"}
            else ""
        )
        if not source_action:
            return {}
        state = self._reviewed_state_from_job(change_id, source_action, org_id)
        if state is None:
            evidence_name = "Exact pre-change NTP" if change_type == "ntp_standardize" else "Reviewed pre-change"
            raise ValueError(
                f"{evidence_name} evidence is unavailable; run dry-run again before apply or rollback."
            )
        key = "approved_pre_change_state" if action == "apply" else "rollback_state"
        return {key: state}

    def _runner_job_spec(
        self,
        intent_path: Path,
        action: str,
        device_id: str | None,
        change_id: str,
        org_id: str,
    ) -> tuple[dict[str, object], str, str | None]:
        """Build the job spec shipped to the runner. Deliberately credential-free:
        the runner resolves credentials from its own local store by device id.

        Legacy YAML inventory remains supported. Devices learned from a runner's
        public catalog are routed back to that exact runner, rather than merely
        to any connector that happens to share its pool.
        """
        # Render and dispatch from the same read, never a later version at this path.
        intent_yaml = intent_path.read_text(encoding="utf-8")
        data = yaml.safe_load(intent_yaml)
        if not isinstance(data, dict):
            raise ValueError("Expected an intent mapping.")
        intent = load_intent_data(data)
        inventory = Inventory(configured_inventory_path(self.paths))
        requested_id = str(device_id or "").strip()
        if not requested_id and intent.targets.device_ids:
            requested_id = str(intent.targets.device_ids[0]).strip()

        catalog_device = self.store.resolve_device(org_id, requested_id) if requested_id else None
        # In runner mode the tenant catalog is authoritative for connector
        # routing. A legacy YAML row may describe the same device, but it does
        # not carry the tenant-bound runner identity needed for safe dispatch.
        device = (
            inventory.find_device(requested_id)
            if requested_id and not (execution_mode() == "runner" and catalog_device is not None)
            else None
        )
        target_runner_id: str | None = None
        pool = runner_pool()
        if device is not None:
            public_device = {
                "id": device.id,
                "host": device.host,
                "platform": device.platform,
                "port": device.port,
            }
        else:
            if catalog_device is None:
                # Group-only legacy intents still resolve through the YAML source
                # of truth. Catalog-backed execution requires one exact target.
                if not requested_id:
                    legacy_target = inventory.resolve_targets(intent.targets, site=intent.site)[0]
                    public_device = {
                        "id": legacy_target.id,
                        "host": legacy_target.host,
                        "platform": legacy_target.platform,
                        "port": legacy_target.port,
                    }
                else:
                    raise ValueError(f"Unknown target device(s): {requested_id}")
            else:
                public_device = {
                    "id": str(catalog_device["canonical_id"]),
                    "host": str(catalog_device["host"]),
                    "platform": str(catalog_device["platform"]),
                    "port": int(catalog_device["port"]),
                }
                pool = str(catalog_device["runner_pool"])
                target_runner_id = str(catalog_device["runner_id"])
        AdapterRegistry.require_execution_support(str(public_device["platform"]), intent.change_type)
        render = render_intent(intent, self.paths, platform=str(public_device["platform"]))
        operation_context = self._operation_context(
            change_id=change_id,
            org_id=org_id,
            action=action,
            change_type=intent.change_type,
        )
        policy_path = configured_policy_path(self.paths)
        payload = {
            "action": action,
            "change_id": change_id,
            "device": public_device,
            "intent_yaml": intent_yaml,
            "rendered_config": render.config,
            "policy_yaml": policy_path.read_text(encoding="utf-8") if policy_path.exists() else "",
            **operation_context,
        }
        if action in {"apply", "rollback"}:
            previous = "lab_dry-run" if action == "apply" else "lab_apply"
            proof = self.store.latest_change_job(org_id, change_id, previous)
            if not proof or proof.status != "completed" or not proof.payload or not proof.signature or not proof.claimed_by:
                raise ValueError("No completed runner job for this reviewed change.")
            if any(proof.payload.get(key) != payload[key] for key in ("device", "intent_yaml", "rendered_config")):
                raise ValueError("Target or commands differ from the reviewed plan. Review the original job before proceeding.")
            prior_runner = proof.claimed_by
            if pool != proof.pool or (target_runner_id and target_runner_id != prior_runner):
                raise ValueError("Connector differs from the reviewed plan.")
            target_runner_id = prior_runner
        return payload, pool, target_runner_id

    def _runner_payload(self, intent_path: Path, action: str, device_id: str | None, change_id: str) -> dict[str, object]:
        """Backward-compatible payload helper for legacy callers and tests."""
        payload, _, _ = self._runner_job_spec(intent_path, action, device_id, change_id, "org_default")
        return payload
