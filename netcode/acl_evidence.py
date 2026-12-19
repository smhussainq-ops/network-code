"""Exact Arista numbered ACL additions. Verification is configuration proof, not a packet test."""
from __future__ import annotations

import hashlib
import re
from ipaddress import IPv4Address, IPv4Network

from netcode.models import AclRuleSpec


def _endpoint(tokens: list[str]) -> str:
    if not tokens:
        raise ValueError("Missing ACL address.")
    address = tokens.pop(0)
    if address == "any":
        return "0.0.0.0/0"
    if address == "host" and tokens:
        return str(IPv4Address(tokens.pop(0))) + "/32"
    return str(IPv4Network(address))


def _port(value: str) -> str:
    if value.isdecimal() and 1 <= int(value) <= 65535:
        return str(int(value))
    if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9-]*", value):
        return value
    raise ValueError("Invalid ACL destination port.")


def _entry(line: str) -> tuple[str, ...]:
    tokens = line.split()
    if len(tokens) < 5 or not tokens[0].isdecimal():
        raise ValueError("Incomplete ACL entry.")
    sequence, action, protocol = tokens[:3]
    addresses = tokens[3:]
    source = _endpoint(addresses)
    destination = _endpoint(addresses)
    port = ""
    if addresses:
        if len(addresses) != 2 or addresses[0] != "eq" or protocol not in {"tcp", "udp"}:
            raise ValueError("The ACL port or rule modifiers cannot be verified.")
        port = _port(addresses[1])
    return str(int(sequence)), action, protocol, source, destination, port


def _check_identity(rule: AclRuleSpec) -> None:
    if not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]*", rule.name) or not 1 <= rule.sequence <= 9999:
        raise ValueError("Invalid ACL name or sequence.")


def section_command(rule: AclRuleSpec) -> str:
    _check_identity(rule)
    return f"show running-config | section ip access-list {rule.name}"


def _expected(rule: AclRuleSpec) -> tuple[str, ...]:
    _check_identity(rule)
    for address in (rule.source, rule.destination):
        parts = address.split()
        _endpoint(parts)
        if parts or not address.isprintable():
            raise ValueError("Unexpected text after ACL address.")
    line = f"{rule.sequence} {rule.action} {rule.protocol} {rule.source} {rule.destination}"
    if rule.destination_port:
        line += " eq " + _port(rule.destination_port)
    return _entry(line)


def check_render(rule: AclRuleSpec, config: str) -> None:
    expected = _expected(rule)
    lines = [line.strip() for line in config.splitlines() if line.strip()]
    header = [f"ip access-list {rule.name}"]
    if rule.remark:
        raise ValueError("The numbered ACL rollback cannot restore a separate remark.")
    if not lines or lines[:-1] != header or _entry(lines[-1]) != expected:
        raise ValueError("Rendered ACL does not contain exactly the reviewed rule.")


def section_state(rule: AclRuleSpec, output: str, *, present: bool) -> str:
    """Return a fingerprint of the other entries only after proving the requested state."""
    expected = _expected(rule)
    header = f"ip access-list {rule.name}"
    lines = [line.strip() for line in output.splitlines() if line.strip()]
    if lines and lines[-1] == "!":
        lines.pop()
    if len(lines) < 2 or lines[0] != header:
        raise ValueError("The exact named ACL section was not returned.")
    previous = 0
    found = False
    surrounding = [header]
    for line in lines[1:]:
        if line.startswith("remark "):
            surrounding.append(line)
            continue
        words = line.split()
        if (len(words) < 3 or not words[0].isdecimal() or words[1] not in {"permit", "deny", "remark"}
                or int(words[0]) <= previous or "..." in line or "--more--" in line.lower()
                or (words[1] != "remark" and len(words) < 5)):
            raise ValueError("Incomplete, ambiguous or unordered ACL section.")
        previous = int(words[0])
        if previous != rule.sequence:
            surrounding.append(line)
            continue
        if not present or _entry(line) != expected:
            raise ValueError("The ACL sequence is occupied or differs from the reviewed rule.")
        found = True
    if found != present:
        raise ValueError("Reviewed ACL sequence is not present.")
    return hashlib.sha256("\n".join(surrounding).encode()).hexdigest()
