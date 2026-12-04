# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
Certification pre-fill engine for TechFacts wizard and template generation.

Loads the certification-to-field mapping from registry/certification-prefill/prefill-map.json
and applies matched certifications to a template data dict, reducing vendor completion burden.

Usage:
    from techfacts.cli.certification_prefill import apply_certification_prefills

    result = apply_certification_prefills(
        certifications=["SOC 2 Type II", "ISO 27001", "FIPS 140-3"],
        template_data={}
    )
    # result.pre_filled  -> dict of field paths and values
    # result.confidence  -> dict of field paths and "confirmed"/"implied"
    # result.sources     -> dict of field paths and which certification supplied it
    # result.remaining   -> list of sections still requiring manual input
    # result.warnings    -> list of human-readable notes
"""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_PREFILL_MAP_PATH = (
    Path(__file__).resolve().parents[4] / "registry" / "certification-prefill" / "prefill-map.json"
)


@dataclass
class PrefillResult:
    """Result of applying certification pre-fills to a template."""

    pre_filled: dict[str, Any] = field(default_factory=dict)
    confidence: dict[str, str] = field(default_factory=dict)
    sources: dict[str, list[str]] = field(default_factory=dict)
    list_appends: dict[str, list[str]] = field(default_factory=dict)
    remaining_sections: list[str] = field(default_factory=list)
    matched_certifications: list[str] = field(default_factory=list)
    unrecognized_certifications: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> str:
        """Return a human-readable summary of the pre-fill result."""
        lines = []
        if self.matched_certifications:
            lines.append(
                f"Matched {len(self.matched_certifications)} certification(s): "
                + ", ".join(self.matched_certifications)
            )
        confirmed = [p for p, c in self.confidence.items() if c == "confirmed"]
        implied = [p for p, c in self.confidence.items() if c == "implied"]
        if confirmed:
            lines.append(f"Pre-filled {len(confirmed)} field(s) with confirmed values.")
        if implied:
            lines.append(
                f"Suggested {len(implied)} field(s) with implied values (vendor should verify)."
            )
        if self.list_appends:
            total_entries = sum(len(v) for v in self.list_appends.values())
            lines.append(f"Appended {total_entries} certification/standard entries to list fields.")
        if self.remaining_sections:
            lines.append(
                "Sections still requiring manual input: " + ", ".join(self.remaining_sections)
            )
        if self.unrecognized_certifications:
            lines.append(
                "Unrecognized certifications (no pre-fill applied): "
                + ", ".join(self.unrecognized_certifications)
            )
        return "\n".join(lines)


def _load_prefill_map() -> dict[str, Any]:
    """Load the certification prefill map from the registry."""
    if not _PREFILL_MAP_PATH.exists():
        logger.warning(
            "Certification prefill map not found at %s. No certifications will be pre-filled.",
            _PREFILL_MAP_PATH,
        )
        return {}
    with _PREFILL_MAP_PATH.open(encoding="utf-8") as f:
        prefill_map: dict[str, Any] = json.load(f)
    return prefill_map


def _normalize(name: str) -> str:
    """Normalize a certification name for matching."""
    return name.lower().strip()


def _match_certification(name: str, cert_map: dict[str, Any]) -> str | None:
    """Return the canonical certification key if the name matches any known cert."""
    normalized = _normalize(name)
    for canonical_key, cert_data in cert_map.items():
        known_names = [_normalize(n) for n in cert_data.get("normalized_names", [])]
        if normalized in known_names or _normalize(canonical_key) == normalized:
            return canonical_key
    return None


def _set_nested(data: dict, path: str, value: Any) -> None:
    """Set a value in a nested dict using dot-notation path."""
    parts = path.split(".")
    current = data
    for part in parts[:-1]:
        if part not in current:
            current[part] = {}
        current = current[part]
    current[parts[-1]] = value


def apply_certification_prefills(
    certifications: list[str],
    template_data: dict | None = None,
    *,
    include_implied: bool = True,
) -> PrefillResult:
    """
    Apply certification pre-fills to a template data dict.

    Args:
        certifications: List of certification names provided by the vendor.
        template_data: Existing template dict to merge pre-fills into.
                       If None, starts from an empty dict.
        include_implied: Whether to apply 'implied' confidence pre-fills.
                         Defaults to True. Set False for conservative mode.

    Returns:
        PrefillResult with pre-filled values, confidence levels, and remaining sections.
    """
    prefill_map_data = _load_prefill_map()
    cert_definitions = prefill_map_data.get("certifications", {})

    result = PrefillResult()

    if template_data is None:
        template_data = {}

    # Track remaining sections across all matched certifications
    all_remaining: set[str] = set()

    for cert_name in certifications:
        canonical = _match_certification(cert_name, cert_definitions)
        if canonical is None:
            result.unrecognized_certifications.append(cert_name)
            result.warnings.append(
                f"'{cert_name}' was not recognized. No pre-fill applied. "
                f"Confirm the exact certification name and resubmit."
            )
            continue

        result.matched_certifications.append(canonical)
        cert_data = cert_definitions[canonical]

        # Apply scalar pre-fills
        for pf in cert_data.get("pre_fills", []):
            path = pf["path"]
            value = pf["value"]
            confidence = pf["confidence"]

            if not include_implied and confidence == "implied":
                continue

            # Conflict detection for scalar fields
            if path in result.pre_filled:
                existing_value = result.pre_filled[path]
                existing_confidence = result.confidence.get(path, "implied")

                if existing_value != value:
                    if existing_confidence == "confirmed" and confidence == "implied":
                        # Keep confirmed, skip implied
                        result.warnings.append(
                            f"Skipped implied pre-fill for '{path}' from '{canonical}' "
                            f"(confirmed value from '{result.sources[path][0]}' takes precedence)."
                        )
                        continue
                    elif existing_confidence == "implied" and confidence == "confirmed":
                        # Override implied with confirmed
                        result.warnings.append(
                            f"Upgraded '{path}' from implied to confirmed via '{canonical}'."
                        )
                    else:
                        # Both confirmed but different values — flag conflict
                        result.warnings.append(
                            f"Conflict for '{path}': '{result.sources[path][0]}' says {existing_value!r}, "
                            f"'{canonical}' says {value!r}. Flagged for manual review."
                        )
                        continue

            result.pre_filled[path] = value
            result.confidence[path] = confidence
            if path not in result.sources:
                result.sources[path] = []
            result.sources[path].append(canonical)

        # Apply list appends
        for list_path, entry in cert_data.get("append_to_lists", {}).items():
            if list_path not in result.list_appends:
                result.list_appends[list_path] = []
            if entry not in result.list_appends[list_path]:
                result.list_appends[list_path].append(entry)

        # Collect remaining sections
        for section in cert_data.get("remaining_sections", []):
            all_remaining.add(section)

        # Add any notes as warnings
        if note := cert_data.get("note"):
            result.warnings.append(f"[{canonical}] {note}")

    # Compute final remaining: remove sections that are fully covered by pre-fills
    result.remaining_sections = sorted(all_remaining)

    return result


def build_prefill_summary_for_wizard(certifications: list[str]) -> dict:
    """
    Build a JSON-serializable summary for the wizard /api/prefill-certifications endpoint.

    Returns a dict with:
        - matched: list of recognized certification names
        - unrecognized: list of unrecognized names
        - pre_fills: list of {path, value, confidence, source, basis} objects
        - list_appends: dict of list field paths to values to append
        - remaining_sections: list of sections still needing manual input
        - warnings: list of human-readable notices
        - summary: human-readable text summary
    """
    result = apply_certification_prefills(certifications)

    pre_fill_map_data = _load_prefill_map()
    cert_definitions = pre_fill_map_data.get("certifications", {})

    # Build detailed pre-fill entries for wizard display
    detailed_pre_fills = []
    for path, value in result.pre_filled.items():
        sources = result.sources.get(path, [])
        # Find the basis text from the first source
        basis = ""
        for source in sources:
            cert_data = cert_definitions.get(source, {})
            for pf in cert_data.get("pre_fills", []):
                if pf["path"] == path:
                    basis = pf.get("basis", "")
                    break
            if basis:
                break

        detailed_pre_fills.append(
            {
                "path": path,
                "value": value,
                "confidence": result.confidence.get(path, "implied"),
                "sources": sources,
                "basis": basis,
            }
        )

    return {
        "matched": result.matched_certifications,
        "unrecognized": result.unrecognized_certifications,
        "pre_fills": detailed_pre_fills,
        "list_appends": result.list_appends,
        "remaining_sections": result.remaining_sections,
        "warnings": result.warnings,
        "summary": result.summary(),
    }
