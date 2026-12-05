# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""MUD (RFC 8520) ingestion for TechFacts template generation and the wizard.

Maps parsed MUD access-control entries onto the same dict shape
`security_profiles.connectivity.network_requirements` uses everywhere else in
the pipeline (see `techfacts.cli.md_parser._COLUMN_ALIASES`), treating
MUD-declared behavior as vendor-confirmed: contradictions against an existing,
manually-declared requirement are flagged for human review rather than
silently overwritten or dropped.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any

from pydantic import ValidationError

from techfacts.models.artifact import NetworkRequirement
from techfacts.validation.mud_loader import MudAce, load_mud_from_file, parse_mud_document

_RequirementKey = tuple[Any, Any, Any, Any]
_EndpointKey = tuple[Any, Any]

# The wizard writes each requirement as a row of a Markdown table that
# tf-generate parses line by line, splitting cells on "|". These characters
# end a line for that parser, for Python's universal newlines or for
# str.splitlines().
_TABLE_BREAKERS = re.compile(r"[\n\r\v\f\x1c-\x1e\x85\u2028\u2029|]")


@dataclass
class MudIngestionResult:
    """Result of mapping one MUD file onto network requirements."""

    network_requirements: list[dict[str, Any]] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)
    conflicts: list[str] = field(default_factory=list)
    skipped: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> str:
        """One-line human-readable summary, for CLI/wizard display."""
        return (
            f"{len(self.network_requirements)} network requirement(s) derived from MUD, "
            f"{len(self.conflicts)} conflict(s), {len(self.skipped)} ACE(s) skipped."
        )


def _ace_to_requirement_dict(ace: MudAce) -> dict[str, Any]:
    """Map one usable MudAce onto a network_requirements-shaped dict.

    Builds a real `NetworkRequirement` and dumps it canonically
    (`by_alias=True, exclude_none=True`, this repo's standard for turning a
    Pydantic model into a JSON-shaped dict) instead of hand-assembling the
    dict, so a future schema change (a new alias, a new default, a
    stricter field) surfaces here as a validation error instead of
    silently drifting. `NetworkRequirement` defines no aliases today, so
    this produces the same 6 keys as before; the return type stays a
    plain dict because every other producer of network_requirements
    entries (`md_parser.py`'s markdown-table parsing) emits dicts too, and
    everything downstream of this function (dedup, conflict comparison,
    eventual artifact assembly) expects that shape.
    """
    endpoint = ace.remote_endpoint or "*"
    port = ace.port_range or "any"
    protocol = ace.protocol or "TCP"
    requirement = NetworkRequirement(
        direction=ace.direction,
        port_range=port,
        protocol=protocol,
        remote_endpoint=endpoint,
        purpose=f"MUD-derived: {endpoint}:{port}/{protocol} (ACE {ace.ace_name})",
        business_critical=True,
    )
    return requirement.model_dump(by_alias=True, exclude_none=True)


def _normalize_endpoint(value: Any) -> str:
    """Comparison-only form of remote_endpoint: schema default filled in, casefolded.

    A caller-supplied requirement that omits remote_endpoint relies on
    NetworkRequirement's own "*" default; comparing raw dict.get() values
    would treat that as different from a MUD-derived entry that fills "*"
    in explicitly. Casefolding also matches hostnames written with
    different capitalization (Cloud.Example.COM vs cloud.example.com). The
    `str()` call is defensive: existing_requirements can come from
    caller-supplied JSON (the wizard's ingest handler), so a non-string
    value here must not raise. The stored dict keeps whatever value it
    already had; only the comparison key uses this.
    """
    return str(value or "*").casefold()


def _normalize_protocol(value: Any) -> str:
    """Comparison-only form of protocol: schema default filled in, casefolded.

    Same reasoning as `_normalize_endpoint`, using NetworkRequirement's
    "TCP" default and covering casing differences like "tcp" vs "TCP".
    """
    return str(value or "TCP").casefold()


def _requirement_key(req: dict[str, Any]) -> _RequirementKey:
    return (
        req.get("direction"),
        _normalize_endpoint(req.get("remote_endpoint")),
        req.get("port_range"),
        _normalize_protocol(req.get("protocol")),
    )


def _endpoint_key(req: dict[str, Any]) -> _EndpointKey:
    return (req.get("direction"), _normalize_endpoint(req.get("remote_endpoint")))


def apply_mud_to_network_requirements(
    mud_path: str,
    existing_requirements: list[dict[str, Any]] | None = None,
) -> MudIngestionResult:
    """Parse a MUD file and map it onto network-requirement dicts.

    Args:
        mud_path: Path to a MUD JSON file.
        existing_requirements: Already-declared network requirements (manual
            entries, SBOM-derived, or otherwise) to check for conflicts
            against. Never mutated.

    Returns:
        A `MudIngestionResult`. On a bad or missing file, `network_requirements`
        is empty and `warnings` explains why. This function never raises.
    """
    result = MudIngestionResult()
    existing_requirements = existing_requirements or []

    try:
        raw = load_mud_from_file(mud_path)
    except (OSError, ValueError) as exc:
        # FileNotFoundError is an OSError subclass (so is PermissionError and
        # IsADirectoryError, which the file-not-found-only check used to miss),
        # and json.JSONDecodeError is a ValueError subclass. Together these
        # cover every way opening or parsing the file can fail.
        result.warnings.append(str(exc))
        return result

    try:
        parsed = parse_mud_document(raw)
    except (AttributeError, TypeError, KeyError) as exc:
        result.warnings.append(f"Could not parse MUD document structure in '{mud_path}': {exc}")
        return result

    result.metadata = parsed.metadata
    result.warnings.extend(parsed.warnings)

    existing_by_endpoint: dict[_EndpointKey, list[dict[str, Any]]] = {}
    for req in existing_requirements:
        existing_by_endpoint.setdefault(_endpoint_key(req), []).append(req)

    seen_keys: set[_RequirementKey] = set()

    for ace in parsed.aces:
        if ace.unsupported_reason:
            result.skipped.append(f"{ace.ace_name}: {ace.unsupported_reason}")
            continue
        if ace.action != "accept":
            result.skipped.append(
                f"{ace.ace_name}: action '{ace.action}' is not 'accept'; "
                "not treated as allowed intent"
            )
            continue

        try:
            mapped = _ace_to_requirement_dict(ace)
        except ValidationError as exc:
            # Every field _ace_to_requirement_dict supplies is a plain
            # string/bool today, so this doesn't currently trip. It guards
            # against a future NetworkRequirement schema change (a new
            # constraint, a stricter type) breaking this function's own
            # "never raises" contract.
            result.skipped.append(f"{ace.ace_name}: failed NetworkRequirement validation: {exc}")
            continue

        if any(isinstance(v, str) and _TABLE_BREAKERS.search(v) for v in mapped.values()):
            # repr() keeps the reported name on one line
            result.skipped.append(
                f"{ace.ace_name!r}: its name, endpoint, port or protocol contains a line "
                "break or '|', which would break the wizard's Markdown table"
            )
            continue

        key = _requirement_key(mapped)

        if key in seen_keys:
            continue
        seen_keys.add(key)

        endpoint_matches = existing_by_endpoint.get(_endpoint_key(mapped), [])
        mapped_protocol = _normalize_protocol(mapped["protocol"])
        is_duplicate_of_existing = any(
            existing.get("port_range") == mapped["port_range"]
            and _normalize_protocol(existing.get("protocol")) == mapped_protocol
            for existing in endpoint_matches
        )
        if is_duplicate_of_existing:
            # An existing entry already declares exactly this rule. This is
            # the second dedup pass (the first is the seen_keys check above,
            # for duplicates within the MUD file itself). Skip it silently,
            # the same as the within-file case, rather than adding a literal
            # duplicate with a different purpose string.
            continue

        for existing in endpoint_matches:
            if (
                existing.get("port_range") != mapped["port_range"]
                or _normalize_protocol(existing.get("protocol")) != mapped_protocol
            ):
                result.conflicts.append(
                    f"MUD declares {mapped['direction']} {mapped['remote_endpoint']} "
                    f"{mapped['port_range']}/{mapped['protocol']} (ACE {ace.ace_name}), "
                    "but an existing requirement for the same endpoint specifies "
                    f"{existing.get('port_range')}/{existing.get('protocol')}. "
                    "MUD is treated as vendor-confirmed; review before removing "
                    "the existing entry."
                )

        result.network_requirements.append(mapped)

    return result


def build_mud_summary_for_wizard(
    mud_path: str,
    existing_requirements: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """JSON-serializable wrapper around `apply_mud_to_network_requirements`.

    The wizard's `/api/ingest-mud` handler (a later sub-project) calls this
    directly.
    """
    result = apply_mud_to_network_requirements(mud_path, existing_requirements)
    return {
        "network_requirements": result.network_requirements,
        "metadata": result.metadata,
        "conflicts": result.conflicts,
        "skipped": result.skipped,
        "warnings": result.warnings,
        "summary": result.summary(),
    }
