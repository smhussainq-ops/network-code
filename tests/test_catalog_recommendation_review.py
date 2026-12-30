"""A known catalog device can receive a signed note, never a model-free action."""
from types import SimpleNamespace

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from test_agent_remediation_compiler import (
    _completion_payload, _review_proposal, _refresh_integrity, _recommendation_signing_secret,
    _proposal, ORG_ID, DEVICE_ID, ENVIRONMENT_ID,
)
from netcode import api
from netcode.store import PlatformStore
from netcode.paths import WorkspacePaths


def payload_and_row(executable=False):
    body = _proposal() if executable else _review_proposal()
    row = dict(canonical_id=DEVICE_ID, site="branch", platform="arista_eos", runner_id="runner-A")
    body["model_revision_id"] = ""
    body["evidence_contract"].update(model_revision_id="", catalog_review=row.copy(), agent_evidence_backed=True)
    return _refresh_integrity(body), row


@pytest.mark.parametrize("case", [
    "match", "missing", "alias", "site", "platform", "runner", "group", "cross_org", "executable",
    "permission", "tamper", "has_revision", "empty_site", "unapproved_model", "wrong_model_site",
])
def test_catalog_has_no_execution_authority(case, monkeypatch):
    body, row = payload_and_row(case == "executable")
    model = None
    if case == "alias":
        row["canonical_id"] = "another"
    if case in ("site", "platform"):
        row[case] = "different"
    if case == "runner":
        row["runner_id"] = "another"
    if case == "empty_site":
        row["site"] = body["evidence_contract"]["catalog_review"]["site"] = body["proposed_intent"]["site"] = ""
    if case == "has_revision":
        body["model_revision_id"] = body["evidence_contract"]["model_revision_id"] = "other"
    if case == "group":
        body["proposed_intent"]["targets"]["device_group"] = "everyone"
    if case == "permission":
        body["evidence_contract"]["sufficient_for_execution"] = True
    if case in ("wrong_model_site", "unapproved_model"):
        model = {"status": "active" if case == "wrong_model_site" else "proposed",
                 "revision_id": "current", "model": {"sites": {"elsewhere": {"devices": {DEVICE_ID: row}}}}}
    if case == "missing":
        row = None
    _refresh_integrity(body)
    if case == "tamper":
        body["evidence_contract"]["catalog_review"]["runner_id"] = "different"
    monkeypatch.setattr(api, "NetworkModelRepository",
                        lambda store: SimpleNamespace(active_revision=lambda *a: model))
    store = SimpleNamespace(resolve_device=lambda *a: row)
    def validate():
        return api._require_agent_recommendation_evidence(
            api.RcaRemediationProposalRequest.model_validate(body),
            store=store, org_id="elsewhere" if case == "cross_org" else ORG_ID,
        )
    if case == "match":
        assert validate() == "arista_eos"
    else:
        with pytest.raises(HTTPException):
            validate()


def test_no_baseline_is_review_only_and_durable(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    workspace = WorkspacePaths(tmp_path)
    workspace.ensure()
    store = PlatformStore(workspace)
    runner = store.create_runner("local", "pilot", "fixture", "fixture", org_id=ORG_ID)
    store.sync_runner_devices(runner, [dict(id=DEVICE_ID, hostname=DEVICE_ID, host="192.0.2.30",
        platform="arista_eos", site="branch", role="edge", aliases=[])], revision="snapshot")
    payload, _ = payload_and_row()
    payload["evidence_contract"]["catalog_review"]["runner_id"] = runner.id
    _refresh_integrity(payload)
    client = TestClient(api.app)
    created = client.post("/api/changes/from-rca", json=payload)
    assert created.status_code == 200
    change = created.json()
    assert change["workflow"]["allowed_actions"] == []
    assert change["change"]["workflow_state"] == "needs_input"
    assert change["review_draft"]["commands"] == change["review_draft"]["rollback"] == []
    key = change["change_id"]
    assert client.post("/api/changes/from-rca", json=payload).json()["change_id"] == key
    assert client.get(f"/api/change/{key}/record").json()["review_draft"]["commands"] == []
    assert client.post(f"/api/change/{key}/complete-rca-draft", json=_completion_payload()).status_code == 409
    assert store.get_change(key).workflow_state == "needs_input"
    assert len(store.list_changes(org_id=ORG_ID, limit=5)) == 1
