# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""RFC 8520 MUD (Manufacturer Usage Description) file loader and parser.

Parses standard MUD JSON files into intermediate access-control-entry (ACE)
records describing a device's declared network behavior. This module has no
dependency on the TechFacts Pydantic schema; see `techfacts.cli.mud_ingestion`
for mapping these records onto `ConnectivityProfile.network_requirements`.

Spec: https://www.rfc-editor.org/rfc/rfc8520
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


def load_mud_from_file(mud_path: str) -> dict[str, Any]:
    """Load a MUD JSON file from disk.

    Args:
        mud_path: Path to a MUD file compliant with RFC 8520.

    Returns:
        The parsed JSON document.

    Raises:
        FileNotFoundError: If `mud_path` does not exist.
        OSError: On other errors opening the file (permission denied, path is
            a directory, etc.).
        json.JSONDecodeError: If the file is not valid JSON.
        ValueError: If the file is not a JSON object, or has no
            `ietf-mud:mud` root object.
    """
    mud_file = Path(mud_path)
    if not mud_file.exists():
        raise FileNotFoundError(f"MUD file not found: {mud_path}")

    with mud_file.open(encoding="utf-8") as f:
        data = json.load(f)

    if not isinstance(data, dict):
        raise ValueError(f"'{mud_path}' is not a JSON object; not a valid RFC 8520 MUD file.")

    if "ietf-mud:mud" not in data:
        raise ValueError(
            f"'{mud_path}' has no 'ietf-mud:mud' root object; not a valid RFC 8520 MUD file."
        )

    return data


def extract_mud_metadata(mud_data: dict[str, Any]) -> dict[str, Any]:
    """Extract provenance fields from a MUD document's root object."""
    mud_root = mud_data.get("ietf-mud:mud", {})
    return {
        "mud_url": mud_root.get("mud-url"),
        "mud_version": mud_root.get("mud-version"),
        "last_update": mud_root.get("last-update"),
        "cache_validity": mud_root.get("cache-validity"),
        "is_supported": mud_root.get("is-supported"),
        "systeminfo": mud_root.get("systeminfo"),
    }


# RFC 791 / RFC 8200 protocol numbers this module maps by name. TechFacts'
# own NetworkRequirement.protocol schema examples are TCP/UDP/ICMP/SCTP, so
# those four (plus ICMPv6) are the ones worth naming; anything else falls
# back to a numbered label in _resolve_protocol rather than a guessed name.
_PROTOCOL_NUMBERS: dict[int, str] = {
    1: "ICMP",
    6: "TCP",
    17: "UDP",
    58: "ICMPv6",
    132: "SCTP",
}

# ACE match keys this module does not resolve to a concrete endpoint. These
# identify a *class* of remote party (any device from the same manufacturer, a
# locally-discovered controller, etc.) rather than a specific host. RFC 8520
# leaves resolving them to local network infrastructure, so there's nothing
# here to map to a firewall rule.
_UNSUPPORTED_MATCH_KEYS: tuple[str, ...] = (
    "ietf-mud:controller",
    "ietf-mud:my-controller",
    "ietf-mud:local-networks",
    "ietf-mud:same-manufacturer",
    "ietf-mud:manufacturer",
    "ietf-mud:model",
)


@dataclass
class MudAce:
    """One parsed Access Control Entry from a MUD document."""

    ace_name: str
    acl_name: str
    direction: str | None  # "inbound" | "outbound" | None if unresolved
    protocol: str | None
    remote_endpoint: str | None
    port_range: str | None
    action: str  # "accept" | "drop" | other
    direction_initiated: str | None = None  # refinement note only, never direction source
    unsupported_reason: str | None = None  # set when this ACE can't be mapped


@dataclass
class MudParseResult:
    """Full parse of one MUD document."""

    metadata: dict[str, Any] = field(default_factory=dict)
    aces: list[MudAce] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


def _acl_direction_map(mud_root: dict[str, Any], warnings: list[str]) -> dict[str, str]:
    """Map each ACL name to a direction, based on which policy block lists it.

    RFC 8520: an ACL referenced under `from-device-policy` governs traffic the
    device initiates (outbound); one under `to-device-policy` governs traffic
    directed at the device (inbound). `ietf-mud:direction-initiated` on a TCP/UDP
    match is a different axis (which side may open the connection) and must
    never be used as the direction source.
    """
    direction_map: dict[str, str] = {}

    def _collect(policy_key: str, direction: str) -> None:
        policy = mud_root.get(policy_key, {})
        access_lists = policy.get("access-lists", {}).get("access-list", [])
        for entry in access_lists:
            name = entry.get("name")
            if not name:
                continue
            if name in direction_map and direction_map[name] != direction:
                warnings.append(
                    f"ACL '{name}' is listed under both from-device-policy and "
                    "to-device-policy; keeping its first-seen direction "
                    f"('{direction_map[name]}')."
                )
                continue
            direction_map[name] = direction

    _collect("from-device-policy", "outbound")
    _collect("to-device-policy", "inbound")
    return direction_map


def _resolve_port(match: dict[str, Any], warnings: list[str], ace_name: str) -> str:
    """Resolve a port or port range from a tcp/udp match block.

    Prefers `destination-port`: RFC 8520 examples put the fixed/remote side's
    port there regardless of direction (the remote service's port on an
    outbound ACE, the device's own listening port on an inbound one). Falls
    back to `source-port` with a warning if that's all the ACE provides.
    """
    port_match = match.get("destination-port")
    used_fallback = False
    if port_match is None:
        port_match = match.get("source-port")
        used_fallback = port_match is not None

    if port_match is None:
        return "any"

    if used_fallback:
        warnings.append(f"ACE '{ace_name}': no destination-port; using source-port instead.")

    operator = port_match.get("operator", "eq")
    if operator == "eq" and "port" in port_match:
        return str(port_match["port"])
    if "lower-port" in port_match and "upper-port" in port_match:
        return f"{port_match['lower-port']}-{port_match['upper-port']}"

    warnings.append(f"ACE '{ace_name}': unsupported port operator '{operator}'; using 'any'.")
    return "any"


def _resolve_protocol(matches: dict[str, Any], warnings: list[str], ace_name: str) -> str:
    """Resolve a protocol name, preferring the tcp/udp sub-match key.

    An IP-layer `protocol` number outside `_PROTOCOL_NUMBERS` is reported as
    `PROTO_<n>` with a warning rather than guessed as TCP: a silent TCP
    default here would misrepresent what the device actually declared.
    """
    if "tcp" in matches:
        return "TCP"
    if "udp" in matches:
        return "UDP"

    for ip_key in ("ipv4", "ipv6"):
        ip_match = matches.get(ip_key)
        if ip_match and "protocol" in ip_match:
            protocol_num = ip_match["protocol"]
            if protocol_num in _PROTOCOL_NUMBERS:
                return _PROTOCOL_NUMBERS[protocol_num]
            warnings.append(
                f"ACE '{ace_name}': unmapped IP protocol number {protocol_num!r}; "
                f"using 'PROTO_{protocol_num}' rather than assuming TCP."
            )
            return f"PROTO_{protocol_num}"

    return "TCP"


_NETWORK_MATCH_KEYS: tuple[str, ...] = (
    "destination-ipv4-network",
    "source-ipv4-network",
    "destination-ipv6-network",
    "source-ipv6-network",
)


def _resolve_remote_endpoint(matches: dict[str, Any]) -> tuple[str | None, str | None]:
    """Resolve a remote hostname or IP/CIDR, and the unsupported match key if
    neither is found.

    Checks the MUD-specific dnsname extension first, then the standard
    ietf-access-control-list prefix fields (a MUD ACE can name a remote
    party by IP/CIDR instead of hostname; `NetworkRequirement.remote_endpoint`
    supports both).

    Returns:
        (remote_endpoint, unsupported_key). Exactly one is None, unless the ACE
        has no recognizable endpoint at all, in which case both are None.
    """
    for ip_key in ("ipv4", "ipv6"):
        ip_match = matches.get(ip_key)
        if not ip_match:
            continue
        for dns_key in ("ietf-acldns:dst-dnsname", "ietf-acldns:src-dnsname"):
            if dns_key in ip_match:
                return ip_match[dns_key], None
        for network_key in _NETWORK_MATCH_KEYS:
            if network_key in ip_match:
                return ip_match[network_key], None
        for unsupported_key in _UNSUPPORTED_MATCH_KEYS:
            if unsupported_key in ip_match:
                return None, unsupported_key

    return None, None


def _tcp_udp_match(matches: dict[str, Any]) -> dict[str, Any]:
    """Return whichever of the tcp/udp sub-match blocks is present."""
    return matches.get("tcp") or matches.get("udp") or {}


def _parse_ace(
    raw_ace: dict[str, Any],
    acl_name: str,
    direction: str | None,
    warnings: list[str],
) -> MudAce:
    ace_name = raw_ace.get("name", "<unnamed-ace>")
    matches = raw_ace.get("matches", {})
    action = raw_ace.get("actions", {}).get("forwarding", "unknown")

    remote_endpoint, unsupported_key = _resolve_remote_endpoint(matches)
    tcp_udp = _tcp_udp_match(matches)
    direction_initiated = tcp_udp.get("ietf-mud:direction-initiated")

    unsupported_reason = None
    if direction is None:
        unsupported_reason = f"ACL '{acl_name}' is not listed in either policy block"
    elif unsupported_key is not None:
        unsupported_reason = f"unsupported match type '{unsupported_key}'"
    elif remote_endpoint is None:
        unsupported_reason = (
            "no dnsname or IP/CIDR match found (matches block has no recognized endpoint)"
        )

    return MudAce(
        ace_name=ace_name,
        acl_name=acl_name,
        direction=direction,
        protocol=_resolve_protocol(matches, warnings, ace_name)
        if unsupported_reason is None
        else None,
        remote_endpoint=remote_endpoint,
        port_range=_resolve_port(tcp_udp, warnings, ace_name)
        if unsupported_reason is None
        else None,
        action=action,
        direction_initiated=direction_initiated,
        unsupported_reason=unsupported_reason,
    )


def parse_mud_document(mud_data: dict[str, Any]) -> MudParseResult:
    """Parse a loaded MUD document into a `MudParseResult`.

    Args:
        mud_data: The dict returned by `load_mud_from_file`.

    Returns:
        A `MudParseResult` covering every ACE the document defines, mappable
        or not.
    """
    result = MudParseResult()
    mud_root = mud_data.get("ietf-mud:mud", {})
    result.metadata = extract_mud_metadata(mud_data)

    direction_map = _acl_direction_map(mud_root, result.warnings)

    acls_root = mud_data.get("ietf-access-control-list:acls", {})
    for acl in acls_root.get("acl", []):
        acl_name = acl.get("name", "<unnamed-acl>")
        direction = direction_map.get(acl_name)
        aces = acl.get("aces", {}).get("ace", [])
        for raw_ace in aces:
            result.aces.append(_parse_ace(raw_ace, acl_name, direction, result.warnings))

    return result
