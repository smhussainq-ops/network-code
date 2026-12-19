"""An adapter and its configured-state reader must come from the same Rez runtime."""
import sys

import pytest

from netcode.adapters.rez import RezAdapterBridge
from netcode.inventory import Device


def _root(root, *, regular, name, configured=True):
    drivers = root / "drivers"
    drivers.mkdir(parents=True)
    if regular:
        (drivers / "__init__.py").write_text("", encoding="utf-8")
    (drivers / "marker.py").write_text(f"ORIGIN = {name!r}\n", encoding="utf-8")
    (drivers / "collector.py").write_text("""
from drivers.marker import ORIGIN
class Sample:
    def __init__(self, host, username, password, port):
        self.host = host
    async def connect(self):
        pass
    async def get_full_state(self):
        return {"origin": ORIGIN}
    async def disconnect(self):
        pass
DRIVER_MAP = {"example": Sample}
""", encoding="utf-8")
    if configured:
        (drivers / "configured_state.py").write_text(
            "async def collect_configured_state(platform, driver, state):\n"
            f"    return {{'origin': {name!r}}}\n", encoding="utf-8")
    return root


@pytest.mark.parametrize("first_regular", [True, False])
@pytest.mark.parametrize("second_regular", [True, False])
def test_aba_load_order_binds_driver_and_reader(tmp_path, first_regular, second_regular):
    path = list(sys.path)
    first = RezAdapterBridge(_root(tmp_path / "one", regular=first_regular, name="one"))
    second = RezAdapterBridge(_root(tmp_path / "two", regular=second_regular, name="two"))
    device = Device("dev", "192.0.2.4", "example", "", "", 22, "dev", None, ())
    for bridge, name in [(first, "one"), (second, "two"), (first, "one")]:
        result = bridge.collect_device_state(device)
        assert result["ok"]
        assert result["state"] == {"origin": name, "configured_state": {"origin": name}}
    assert sys.path == path


def test_missing_reader_does_not_borrow_neighboring_package(tmp_path):
    other = RezAdapterBridge(_root(tmp_path / "a", regular=True, name="other"))
    assert other.supported_platforms() == ["example"]
    bridge = RezAdapterBridge(_root(tmp_path / "b", regular=False, name="b", configured=False))
    device = Device("dev", "192.0.2.4", "example", "", "", 22, "dev", None, ())
    result = bridge.collect_device_state(device)
    assert result["ok"] and result["state"] == {"origin": "b"}
    assert any("configured_state" in warning for warning in result["warnings"])


def test_pinned_root_never_falls_back_to_another_checkout(tmp_path, monkeypatch):
    monkeypatch.setenv("NETCODE_REZ_ROOT", str(tmp_path))
    bridge = RezAdapterBridge()
    assert bridge.root == tmp_path
    assert bridge.driver_map() == {}


def test_default_runtime_supports_late_imports_and_keeps_driver_identity(tmp_path, monkeypatch):
    runtime = _root(tmp_path / "runtime", regular=False, name="pinned")
    (runtime / "helper_for_late_load.py").write_text("VALUE = 17\n", encoding="utf-8")
    monkeypatch.setenv("NETCODE_REZ_ROOT", str(runtime))
    monkeypatch.setattr(sys, "modules", {
        k: v for k, v in sys.modules.items() if k != "drivers" and not k.startswith("drivers.")
    })
    monkeypatch.setattr(sys, "path", list(sys.path))
    first = RezAdapterBridge().driver_map()["example"]
    assert RezAdapterBridge().driver_map()["example"] is first
    from helper_for_late_load import VALUE
    assert VALUE == 17


def test_failed_load_preserves_original_runtime_and_path(tmp_path):
    runtime = _root(tmp_path / "runtime", regular=False, name="broken")
    (runtime / "drivers" / "collector.py").write_text("raise ValueError('not ready')\n")
    path = list(sys.path)
    original = sys.modules.get("drivers")
    assert RezAdapterBridge(runtime).driver_map() == {}
    assert sys.modules.get("drivers") is original
    assert sys.path == path
