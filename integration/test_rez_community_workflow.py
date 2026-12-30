"""Offline cross-repo contract. Run explicitly with NETCODE_REZ_ROOT, using clean test-only checkouts.

The answer, classifier choice, plan status, actor, initial baseline and EOS transport are
fixtures. No server, real operator login, network, or device. Do not count as live acceptance.
"""
import copy
import json
import os
import sys
from concurrent.futures import ThreadPoolExecutor
from io import BytesIO
from pathlib import Path

from fastapi.testclient import TestClient

from netcode import api, entitlements, lab, runner_agent as agent, runner_hub as hub
from netcode.bootstrap import init_workspace
from netcode.network_model import NETWORK_MODEL_SCHEMA
from netcode.network_model_lifecycle import activate_verified_revision, approve_with_git
from netcode.network_model_store import NetworkModelRepository
from netcode.paths import WorkspacePaths
from netcode.store import PlatformStore, record_to_dict
from netcode.yamlio import write_yaml

NC = Path(__file__).resolve().parent.parent
REZ = Path(os.environ["NETCODE_REZ_ROOT"]).resolve(strict=True)
assert Path(api.__file__).resolve().parent.parent == NC
assert Path.cwd().resolve() == NC
assert os.environ.get("REZ_ENV") == "test" and os.environ.get("REZ_RUNTIME_DIR")
sys.path[:0] = [str(REZ), str(REZ / "tests" / "contracts")]
import license_validator
from test_post_answer_review import sample, capture, review_proposal, build_remediation_proposal

RULE = dict(name="Finance", sequence=30, action="permit", protocol="tcp",
            source="192.0.2.8/32", destination="192.0.2.9/32", destination_port="443")
ENTRY = "30 permit tcp 192.0.2.8/32 192.0.2.9/32 eq 443"
DENY = "40 deny tcp 192.0.2.8/32 192.0.2.9/32"
ACL = "ip access-list Finance"


def test_runtime_bound_to_selected_rez():
    from netcode.adapters.rez import RezAdapterBridge

    bridge = RezAdapterBridge()
    assert bridge.root.resolve() == REZ
    drivers = bridge.driver_map()
    assert {"arista_eos", "cisco_ios"} <= drivers.keys(), bridge.health()["error"]
    assert Path(bridge._configured_reader.__code__.co_filename).resolve() == REZ / "drivers/configured_state.py"
    assert all(
        Path(sys.modules[cls.__module__].__file__).resolve().parent == REZ / "drivers"
        for cls in drivers.values()
    )


def activate(paths,store,org,env,row):
    repo=NetworkModelRepository(store)
    device=row["id"]
    domains=["identity","sites","topology","security_policy"]
    repo.create_revision({
        "schema":NETWORK_MODEL_SCHEMA,"org_id":org,"environment_id":env,"revision_id":"reviewed-in-test",
        "status":"proposed","source":{"type":"manual_review","reference":"fixture"},
        "coverage":{"domains":domains},
        "authority_bindings":{d:{"source":"manual_review","mode":"propose"} for d in domains},
        "model":{"sites":{"west":{"devices":{device:{"role":"edge","platform":row["platform"]}}}},
                 "devices":{device:{"role":"edge","site":"west","platform":row["platform"]}}},
    },created_by="fixture")
    args=dict(org_id=org,environment_id=env,revision_id="reviewed-in-test",git_root=paths.git_workspace)
    approve_with_git(repo,approved_by="fixture",**args)
    activate_verified_revision(repo,store,actor="fixture",initial_baseline=True,**args)
    return repo

class ACLSession:
    def __init__(self):
        self.lines = [DENY]
        self.staged = None
        self.sent = []
    def show(self,adapter,cmd):
        assert adapter.device.id=="dist-a"
        assert cmd in ("show running-config | section "+ACL, "show running-config")
        return ACL+"\n   "+"\n   ".join(self.lines)+"\n!"
    def send(self,adapter,cmd):
        assert adapter.device.id=="dist-a"
        line=cmd.strip()
        self.sent.append(line)
        if line.startswith("configure session "):
            assert self.staged is None
            self.staged = self.lines.copy()
        elif line==ACL:
            assert self.staged is not None
        elif line==ENTRY:
            assert self.staged==[DENY]
            self.staged.insert(0,ENTRY)
        elif line=="no 30":
            assert self.staged==[ENTRY,DENY]
            self.staged=[DENY]
        elif line=="show session-config diffs":
            return ("+" if ENTRY in self.staged else "-")+ENTRY
        elif line=="commit":
            self.lines=self.staged
            self.staged=None
        elif line=="abort":
            self.staged=None
        else:
            raise AssertionError("Unexpected runner command")
        return "ok"

def test_catalog_to_runner(tmp_path,monkeypatch):
    paths=WorkspacePaths(tmp_path)
    init_workspace(paths)
    monkeypatch.chdir(tmp_path)
    org,env="tenant","region"
    ctx,data,sections=sample()
    before=copy.deepcopy(data)
    monkeypatch.setenv("NETCODE_AUTH","1")
    monkeypatch.setenv("NETCODE_ADMIN_TOKEN","fixture-only")
    monkeypatch.setenv("REZ_REMEDIATION_REVIEW_SECRET","offline-test-only-review-contract")
    monkeypatch.setenv("NETCODE_EXECUTION","runner")
    monkeypatch.setenv("NETCODE_LICENSE_ENFORCEMENT","1")
    monkeypatch.setenv("NETCODE_ENTITLEMENT_URL","https://authority.invalid/fixture")
    monkeypatch.setenv("NETCODE_ENTITLEMENT_TOKEN","fixture-only")
    monkeypatch.setattr(entitlements,"_CACHE",{})
    def authority(req,timeout):
        assert req.full_url=="https://authority.invalid/fixture"
        assert req.get_header("X-rezonance-org-id")==org
        return BytesIO(json.dumps(dict(plan_id="community",platform_available=True,
            entitlements=license_validator._default_entitlements("community"))).encode())
    monkeypatch.setattr(entitlements.urllib.request,"urlopen",authority)
    client=TestClient(api.app,headers={"Authorization":"Bearer fixture-only","X-Rezonance-Org-ID":org,
        "X-Rezonance-User":"operator@example.invalid","X-Rezonance-User-ID":"engineer","X-Rezonance-Role":"operator"})
    db=PlatformStore(paths)
    runner=db.create_runner("offline","test","fixture","fixture",org_id=org)
    row=dict(id="dist-a",hostname="dist-a",host="192.0.2.22",port=22,platform="arista_eos",site="west",role="edge",aliases=[])
    db.sync_runner_devices(runner,[row],revision="fixture")
    monkeypatch.setattr(agent,"INVENTORY_FILE",tmp_path/"fixture.yaml")
    monkeypatch.setattr(agent,"POLICY_FILE",tmp_path/"fixture-policy.yaml")
    monkeypatch.setattr(agent,"OPERATION_LEDGER_FILE",tmp_path/"fixture-ops.db")
    monkeypatch.setenv("NETCODE_RUNNER_WORKSPACE",str(NC))
    write_yaml(agent.INVENTORY_FILE,{"devices":[row]})
    eos=ACLSession()
    monkeypatch.setattr(lab.AristaEOSLabAdapter,"connect",lambda self: None)
    monkeypatch.setattr(lab.AristaEOSLabAdapter,"disconnect",lambda self: None)
    monkeypatch.setattr(lab.AristaEOSLabAdapter,"show",lambda self,cmd:eos.show(self,cmd))
    monkeypatch.setattr(lab.AristaEOSLabAdapter,"_send_checked",lambda self,cmd:eos.send(self,cmd))

    selection=capture(ctx,data,sections)
    def resolve(context,events):
        return dict(context,_review_catalog_target=db.resolve_device(org,"dist-a"))
    recommendation=review_proposal(selection,data,ctx,"offline-incident",resolve,build_remediation_proposal)
    assert data==before and recommendation
    def post(url,body,expected=200):
        res=client.post("/api/"+url,json=body)
        assert res.status_code==expected, (url,res.status_code,str(res.json().get("detail",""))[:170])
        return res.json()
    created=post("changes/from-rca",recommendation["payload"])
    cid=created["change_id"]
    assert created["draft_only"] and db.get_change(cid).workflow_state=="needs_input"
    assert post("changes/from-rca",recommendation["payload"])["change_id"]==cid
    completion={
        "proposed_intent":{"change_type":"acl_rule","site":"west","targets":{"device_ids":["dist-a"]},"acl":RULE},
        "expected_outcome":"Allow the reviewed HTTPS flow before the existing deny.",
        "verification_checks":["Verify exact traffic at the reviewed ACL sequence."],
    }
    complete="change/"+cid+"/complete-rca-draft"
    approve="change/"+cid+"/approve"
    post(complete,completion,409)
    assert not db.list_jobs() and db.get_change(cid).workflow_state=="needs_input"
    repo=activate(paths,db,org,env,row)
    wrong=copy.deepcopy(completion)
    wrong["proposed_intent"]["targets"]["device_ids"]=["other"]
    post(complete,wrong,409)
    compiled=post(complete,completion)
    assert compiled["human_approval_required"] and not compiled["device_write_performed"]
    assert db.get_change(cid).workflow_state=="validated", db.get_change(cid).workflow_state
    assert not db.list_jobs()
    post(complete,completion,409)
    args=dict(intent_path=compiled["intent_path"],change_id=cid,device_id="dist-a")
    def consume(action):
        job=hub.poll_for_job(db,runner,wait_seconds=4)
        assert job and job.change_id==cid and job.target_runner_id==runner.id and job.action==action
        raw=record_to_dict(job)
        result=agent._execute_job(raw)
        assert result.get("ok",result.get("status")=="pass"), str(result.get("message") or result.get("error"))[:180]
        calls=list(eos.sent)
        if action.startswith("lab_"):
            replay=agent._execute_job(raw)
            assert replay.get("status")=="pass" and eos.sent==calls
        sig=hub.sign_result("fixture",result)
        receipt=hub.submit_job_result(db,runner,job.id,result,sig,job.lease_token)
        assert receipt["ok"]
        repeated=hub.submit_job_result(db,runner,job.id,result,sig,job.lease_token)
        assert repeated["ok"] and repeated["replayed"]
    def stage(action):
        sent=post("lab/"+action,args)
        assert sent["ok"] and sent["queued"]
        consume("lab_"+action)
    stage("dry-run")
    assert eos.lines==[DENY] and eos.staged is None and eos.sent[-1]=="abort"
    assert not post("lab/apply",args)["ok"]
    post(approve,{},409)
    post(approve,{"operator_ack":True},409)
    record=client.get("/api/change/"+cid+"/record").raise_for_status().json()
    assert record["review_digest"] and record["intent_review"]["revision_id"]=="change-"+cid.lower()
    approval=dict(operator_ack=True,expected_intent_digest=record["review_digest"],permanence="permanent")
    post(approve,approval,409)
    approval["expected_model_digest"]=record["intent_review"]["digest"]
    plan=Path(compiled["intent_path"])
    original=plan.read_bytes()
    plan.write_bytes(original+b"\n# edited after review\n")
    try:
        post(approve,approval,409)
        assert db.get_change(cid).workflow_state=="dry_run_passed"
        assert repo.active_revision(org,env)["revision_id"]=="reviewed-in-test"
    finally:
        plan.write_bytes(original)
    assert post(approve,approval)["operator_acknowledged"]
    assert repo.active_revision(org,env)["revision_id"]=="reviewed-in-test"
    assert db.get_change(cid).workflow_state=="approved" and not eos.sent.count("commit")
    stage("apply")
    assert eos.lines==[ENTRY,DENY] and eos.sent.count("commit")==1
    with ThreadPoolExecutor(max_workers=1) as pool:
        verification=pool.submit(post,"verify/intent",args)
        consume("read_verify")
        assert verification.result(timeout=7)["ok"]
    assert db.get_change(cid).workflow_state=="verified"
    assert repo.active_revision(org,env)["revision_id"]=="change-"+cid.lower()
    stage("rollback")
    assert db.get_change(cid).workflow_state=="rolled_back"
    assert repo.active_revision(org,env)["revision_id"]=="reviewed-in-test"
    assert eos.lines==[DENY] and eos.staged is None and eos.sent.count("commit")==2
    assert len(db.list_jobs())==4 and all(j.status=="completed" for j in db.list_jobs())
    assert data==before
    for module in ("netcode_remediation","sdk_session_manager","sdk_tools.recommendation_capture","license_validator"):
        assert Path(sys.modules[module].__file__).resolve().is_relative_to(REZ), module
    for module in (api, lab, agent, hub):
        assert Path(module.__file__).resolve().is_relative_to(NC)
