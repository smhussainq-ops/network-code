"""Proof required for a numbered addition to an existing EOS ACL."""
from types import SimpleNamespace

import pytest

from netcode.lab import AristaEOSLabAdapter
from netcode.models import AclRuleIntent, RenderResult
from netcode.runner_checks import local_policy_gate

HEADER = "ip access-list Partners"
ENTRY = "120 permit tcp 192.0.2.24/32 198.51.100.0/24 eq 8443"
OTHER = "150 deny ip any any"


def intent_and_render():
    intent = AclRuleIntent.model_validate({
        "site": "site-a", "targets": {"device_ids": ["edge"]},
        "acl": {"name": "Partners", "sequence": 120, "action": "permit", "protocol": "tcp",
                "source": "192.0.2.24/32", "destination": "198.51.100.0/24", "destination_port": "8443"},
    })
    render = RenderResult(template_path="acl_rule.j2", config=f"{HEADER}\n   {ENTRY}\n", variables={})
    return intent, render


def make_adapter(output):
    adapter = AristaEOSLabAdapter(SimpleNamespace(id="edge", platform="arista_eos"))
    adapter.show = lambda _: output
    adapter.connect = lambda: None
    adapter.disconnect = lambda: None
    adapter.config_session = lambda *_: pytest.fail("No session should have been staged")
    return adapter


@pytest.mark.parametrize("case", [
    "exact", "host-form", "wrong-list", "missing-source", "wrong-source", "wrong-destination",
    "wrong-action", "wrong-port", "broader", "udp", "duplicate", "extra-option", "empty",
    "header-only", "missing-header", "clipped", "extra-section", "unordered",
])
def test_exact_positive_traffic_and_no_partial_matches(case):
    intent, _ = intent_and_render()
    entry = {
        "wrong-action": ENTRY.replace("permit", "deny"),
        "wrong-port": ENTRY.replace("8443", "443"),
        "broader": ENTRY.replace(" eq 8443", ""),
        "wrong-source": ENTRY.replace(".24/32", ".0/24"),
        "missing-source": ENTRY.replace("192.0.2.24/32 ", ""),
        "wrong-destination": ENTRY.replace("/24 ", "/25 "),
        "udp": ENTRY.replace("tcp", "udp"),
        "duplicate": ENTRY + "\n   " + ENTRY,
        "extra-option": ENTRY + " established",
        "host-form": ENTRY.replace("192.0.2.24/32", "host 192.0.2.24"),
    }.get(case, ENTRY)
    output = {
        "wrong-list": HEADER + "Backup\n   " + ENTRY,
        "empty": "",
        "header-only": HEADER,
        "missing-header": ENTRY,
        "clipped": HEADER + "\n   " + ENTRY + "\n   150 deny ip ...",
        "extra-section": HEADER + "\n   " + ENTRY + "\nip access-list Other",
        "unordered": HEADER + "\n   " + OTHER + "\n   " + ENTRY,
    }.get(case, HEADER + "\n   " + entry + "\n   " + OTHER)
    result = make_adapter(output).verify_intent(intent)
    assert result.status == ("pass" if case in {"exact", "host-form"} else "fail")


@pytest.mark.parametrize("output,expected", [
    (HEADER + "\n   " + OTHER, "pass"),
    (HEADER + "\n   " + ENTRY, "fail"),
    (HEADER + "\n   120 deny udp any any", "fail"),
    (HEADER + "\n   120 remark reserved", "fail"),
    (HEADER + "\n   150 deny tcp", "fail"),
    ("% Invalid input", "fail"),
    ("", "fail"),
])
def test_rollback_proves_sequence_absent_in_named_section(output, expected):
    intent, _ = intent_and_render()
    assert make_adapter(output).verify_intent(intent, present=False).status == expected


def test_connector_policy_understands_only_reviewed_numbered_rule():
    intent, render = intent_and_render()
    assert local_policy_gate(intent, render, "")["ok"]
    restrictive = "render_scope:\n  acl_rule_allowed_prefixes: ['ip access-list ', '   deny ']\n"
    assert not local_policy_gate(intent, render, "", restrictive)["ok"]
    assert not local_policy_gate(intent, render, "render_scope:\n  blocked_fragments: ['permit tcp']")["ok"]
    for changed in (
        render.config.replace("8443", "4444"), render.config.replace("Partners", "Other"),
        render.config + "   130 permit tcp any any\n", render.config + "   140 statistics per-entry\n",
    ):
        assert not local_policy_gate(intent, render.model_copy(update={"config": changed}), "")["ok"]


@pytest.mark.parametrize("case", ["drift", "different-device", "missing", "changed-intent", "occupied", "rollback-drift"])
def test_acl_preflight_never_overwrites_or_reverts_another_rule(case):
    intent, render = intent_and_render()
    output = HEADER + "\n   " + OTHER
    adapter = make_adapter(output)
    proof = adapter._acl_preflight(intent, render, "dry-run")
    if case == "occupied":
        adapter.show = lambda _: HEADER + "\n   120 deny ip any any"
        result = adapter.dry_run(intent, render)
    elif case == "rollback-drift":
        adapter.show = lambda _: HEADER + "\n   " + ENTRY.replace("8443", "443") + "\n   " + OTHER
        adapter.operation_context["rollback_state"] = proof
        result = adapter.rollback(intent, render)
    else:
        if case == "drift":
            adapter.show = lambda _: output.replace("150", "140")
        if case == "different-device":
            proof["device_id"] = "other"
        if case == "changed-intent":
            intent.acl.destination_port = "443"
            render.config = render.config.replace("8443", "443")
        if case != "missing":
            adapter.operation_context["approved_pre_change_state"] = proof
        result = adapter.apply(intent, render)
    assert result.status == "fail" and result.evidence["write_started"] is False
