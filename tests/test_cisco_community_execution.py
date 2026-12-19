from __future__ import annotations

from pathlib import Path

import pytest

from netcode.adapters.registry import AdapterRegistry
from netcode.bootstrap import init_workspace
from netcode.fleet import plan_fleet_rollout
from netcode.jobs import JobRunner
from netcode.orchestrator import create_desired_state_intent, run_static_pipeline
from netcode.paths import WorkspacePaths
from netcode.runner_agent import _runner_workspace_root
from netcode.store import PlatformStore


def _workspace(tmp_path: Path) -> WorkspacePaths:
    paths = WorkspacePaths(tmp_path)
    init_workspace(paths)
    (paths.inventories / "lab.yaml").write_text(
        """lab_type: cisco_gns3
defaults:
  platform: cisco_ios
  username: local-user
  password: local-password
  port: 22
devices:
- id: gns3-r1
  hostname: gns3-r1
  host: 192.0.2.10
  groups: [community]
  site: site-101
""",
        encoding="utf-8",
    )
    return paths


@pytest.mark.parametrize("alias", ["ios", "iosxe", "ios-xe", "cisco_xe", "cisco_iosxe", "cisco_ios_xe"])
def test_cisco_ios_xe_aliases_share_one_governed_adapter(alias: str) -> None:
    assert AdapterRegistry.normalize_execution_platform(alias) == "cisco_ios"


def test_cisco_ntp_pipeline_uses_cisco_template(tmp_path: Path) -> None:
    paths = _workspace(tmp_path)
    intent_path = create_desired_state_intent(
        paths,
        change_type="ntp_standardize",
        site="site-101",
        device_id="gns3-r1",
        requested_by="marcus",
        values={"servers": "10.0.0.10,10.0.0.11", "prefer_first": True},
    )

    result = run_static_pipeline(paths, intent_path, platform="cisco_ios")

    assert result.status == "pass"
    assert Path(result.render.template_path).parts[-2:] == (
        "cisco_ios",
        "ntp_standardize.j2",
    )
    assert result.render.config == "ntp server 10.0.0.10 prefer\nntp server 10.0.0.11\n"


def test_runner_template_root_is_independent_of_launch_directory(monkeypatch, tmp_path: Path) -> None:
    monkeypatch.delenv("NETCODE_RUNNER_WORKSPACE", raising=False)
    monkeypatch.chdir(tmp_path)

    assert _runner_workspace_root() == Path(__file__).resolve().parents[1]


def test_cisco_vlan_rollout_is_blocked_before_creating_a_rollout(tmp_path: Path) -> None:
    paths = _workspace(tmp_path)

    with pytest.raises(ValueError, match="Governed 'add_vlan' execution is not available"):
        plan_fleet_rollout(
            paths,
            change_type="add_vlan",
            values={"vlan_id": 90, "name": "COMMUNITY"},
            device_ids=["gns3-r1"],
            device_group=None,
            canary_size=1,
            batch_size=1,
            description="unsupported Cisco rollout",
            requested_by="marcus",
        )

    assert PlatformStore(paths).list_rollouts() == []


def test_control_plane_carries_signed_dry_run_state_to_apply_and_apply_state_to_rollback(tmp_path: Path) -> None:
    paths = _workspace(tmp_path)
    intent_path = create_desired_state_intent(
        paths,
        change_type="ntp_standardize",
        site="site-101",
        device_id="gns3-r1",
        requested_by="marcus",
        values={"servers": "10.0.0.10", "prefer_first": True},
    )
    store = PlatformStore(paths)
    change = store.create_change(intent_path, "gns3-r1", requested_by="marcus")
    state = {
        "schema": "netcode.ntp-pre-change.v1",
        "device_id": "gns3-r1",
        "platform": "cisco_ios",
        "managed_servers": ["10.0.0.10"],
        "prior_lines": {},
        "fingerprint": "reviewed",
    }
    dry_job = store.create_job(change.id, "lab_dry-run")
    store.update_job(dry_job.id, "completed", "passed", {"status": "pass", "evidence": {"rollback_state": state}})
    runner = JobRunner(paths, store=store)

    apply_context = runner._operation_context(
        change_id=change.id,
        org_id=change.org_id,
        action="apply",
        change_type="ntp_standardize",
    )
    assert apply_context == {"approved_pre_change_state": state}

    apply_job = store.create_job(change.id, "lab_apply")
    store.update_job(apply_job.id, "completed", "passed", {"status": "pass", "evidence": {"rollback_state": state}})
    rollback_context = runner._operation_context(
        change_id=change.id,
        org_id=change.org_id,
        action="rollback",
        change_type="ntp_standardize",
    )
    assert rollback_context == {"rollback_state": state}


def test_apply_is_blocked_when_reviewed_dry_run_state_is_missing(tmp_path: Path) -> None:
    paths = _workspace(tmp_path)
    store = PlatformStore(paths)
    intent_path = create_desired_state_intent(
        paths,
        change_type="ntp_standardize",
        site="site-101",
        device_id="gns3-r1",
        requested_by="marcus",
        values={"servers": "10.0.0.10"},
    )
    change = store.create_change(intent_path, "gns3-r1", requested_by="marcus")

    with pytest.raises(ValueError, match="Exact pre-change NTP evidence is unavailable"):
        JobRunner(paths, store=store)._operation_context(
            change_id=change.id,
            org_id=change.org_id,
            action="apply",
            change_type="ntp_standardize",
        )


def test_custom_apply_carries_reviewed_dry_run_state_and_rollback_uses_reviewed_commands(
    tmp_path: Path,
) -> None:
    paths = _workspace(tmp_path)
    store = PlatformStore(paths)
    intent_path = create_desired_state_intent(
        paths,
        change_type="custom_config",
        site="site-101",
        device_id="gns3-r1",
        requested_by="marcus",
        values={
            "description": "reviewed logging change",
            "config_lines": "service timestamps log datetime msec",
            "rollback_lines": "no service timestamps log datetime msec",
            "verify_contains": "service timestamps log datetime msec",
        },
    )
    change = store.create_change(intent_path, "gns3-r1", requested_by="marcus")
    state = {
        "schema": "netcode.custom-config-pre-change.v1",
        "device_id": "gns3-r1",
        "platform": "cisco_ios",
        "running_config_fingerprint": "a" * 64,
    }
    dry_job = store.create_job(change.id, "lab_dry-run")
    store.update_job(
        dry_job.id,
        "completed",
        "passed",
        {"status": "pass", "evidence": {"rollback_state": state}},
    )
    runner = JobRunner(paths, store=store)

    assert runner._operation_context(
        change_id=change.id,
        org_id=change.org_id,
        action="apply",
        change_type="custom_config",
    ) == {"approved_pre_change_state": state}
    assert runner._operation_context(
        change_id=change.id,
        org_id=change.org_id,
        action="rollback",
        change_type="custom_config",
    ) == {}


def test_newer_failed_dry_run_invalidates_older_successful_evidence(tmp_path: Path) -> None:
    paths = _workspace(tmp_path)
    runner = JobRunner(paths, store=PlatformStore(paths))
    state = {"schema": "netcode.ntp-pre-change.v1"}
    change = runner.store.create_change(tmp_path / "one.yaml", "switch", org_id="org-1")
    good = runner.store.create_job(change.id, "lab_dry-run")
    runner.store.update_job(good.id, "completed", "ok", {"evidence": {"rollback_state": state}})
    assert runner._ntp_state_from_job(change.id, "dry-run", "org-1") == state
    assert runner._ntp_state_from_job(change.id, "dry-run", "unrelated") is None
    failed = runner.store.create_job(change.id, "lab_dry-run")
    assert runner._ntp_state_from_job(change.id, "dry-run", "org-1") is None
    runner.store.update_job(failed.id, "failed", "not proven", {})
    assert runner._ntp_state_from_job(change.id, "dry-run", "org-1") is None
