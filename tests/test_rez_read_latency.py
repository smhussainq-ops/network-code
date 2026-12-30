"""The pager setup must not delay or corrupt the requested read."""
from types import SimpleNamespace
import sys

import pytest

from netcode import inventory, runner_agent


@pytest.fixture
def shell(monkeypatch):
    calls = []
    device = SimpleNamespace(id="node", hostname="node", platform="eos", port=22,
                             connection_options={}, username="", password="", host="192.0.2.1")
    output = "node#show ip route\n" + "route\n" * 5000 + "last entry\nnode#"
    state = SimpleNamespace(calls=calls, device=device, output=output, failures=set())
    monkeypatch.setattr(inventory, "Inventory", lambda _: SimpleNamespace(find_device=lambda _: device))

    def run(mode, command, **kw):
        calls.append((mode, command))
        assert not kw["strip_prompt"] and not kw["strip_command"]
        if (mode, command) in state.failures:
            raise TimeoutError("no response")
        return "node#" if command == "terminal length 0" else output

    def connect(**opts):
        calls.append(("connect", opts["device_type"]))
        return SimpleNamespace(enable=lambda: None, disconnect=lambda: calls.append(("close", "")),
                               send_command=lambda c, **kw: run("prompt", c, **kw),
                               send_command_timing=lambda c, **kw: run("timing", c, **kw))

    monkeypatch.setitem(sys.modules, "netmiko", SimpleNamespace(ConnectHandler=connect))
    return state


def read(command="show ip route"):
    return runner_agent._execute_rez_ssh_command(dict(device="node", command=command))


@pytest.mark.parametrize("platform", ["arista_eos", "ios-xe", "nxos"])
def test_fast_pager_setup_is_prompt_bound(shell, platform):
    shell.device.platform = platform
    answer = read()
    assert answer["ok"] and answer["stdout"] == shell.output
    assert shell.calls[1:] == [("prompt", "terminal length 0"), ("prompt", "show ip route"), ("close", "")]


def test_pager_timeout_retains_previous_method(shell):
    shell.failures.add(("prompt", "terminal length 0"))
    assert read()["stdout"] == shell.output
    assert shell.calls[1:3] == [("prompt", "terminal length 0"), ("timing", "terminal length 0")]


def test_data_timeout_falls_back_and_preserves_frame(shell):
    shell.failures.add(("prompt", "show ip route"))
    assert read()["stdout"] == shell.output
    assert shell.calls[-2:] == [("timing", "show ip route"), ("close", "")]


def test_failure_cannot_return_a_success_or_old_output(shell):
    assert read()["ok"]
    shell.failures.update({("prompt", "show ip route"), ("timing", "show ip route")})
    failed = read()
    assert not failed["ok"] and failed["stdout"] == ""
    assert shell.calls.count(("close", "")) == 2


def test_other_driver_does_not_receive_a_pager_command(shell):
    shell.device.platform = "junos"
    assert read()["stdout"] == shell.output
    assert shell.calls[1:] == [("prompt", "show ip route"), ("close", "")]


def test_blocked_before_connect(shell):
    assert not read("configure terminal")["ok"]
    assert not shell.calls
