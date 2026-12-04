# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Facts the badge and summary card read from a parsed artifact JSON document.

Both exporters load the artifact file with ``json.load``, so the keys are the
JSON names the artifact model writes (its aliases): ``notAfter``, not
``not_after``. A ``None`` result means the artifact does not carry the data;
callers must show that instead of a clean result.
"""

from datetime import UTC, datetime, timedelta
from typing import Any

SEVERITIES = ("critical", "high", "medium", "low")

# bom_references keys with their BOM type names, in display order
BOM_TYPES = {
    "sbom": "SBOM",
    "cbom": "CBOM",
    "hbom": "HBOM",
    "mbom": "MBOM",
    "obom": "OBOM",
    "saasbom": "SaaSBOM",
    "vex": "VEX",
}


def profile(component: dict[str, Any], name: str) -> dict[str, Any]:
    """One security profile of a component, or an empty dict when it is absent."""
    return (component.get("security_profiles") or {}).get(name) or {}


def bom_types(component: dict[str, Any]) -> list[str]:
    """BOM types a component names in bom_references."""
    references = profile(component, "lifecycle").get("bom_references") or {}
    return [name for key, name in BOM_TYPES.items() if references.get(key)]


def vulnerability_counts(artifact: dict[str, Any]) -> dict[str, int] | None:
    """Vulnerability counts by severity, summed over the components' VEX summaries.

    Returns:
        ``{"critical": n, "high": n, "medium": n, "low": n}``, or None when no
        component has a vulnerability summary (the vendor supplied no VEX).
    """
    summaries = [
        summary
        for component in artifact.get("components", [])
        if (summary := profile(component, "observability").get("vulnerability_summary"))
    ]
    if not summaries:
        return None
    return {
        severity: sum(summary.get(f"{severity}_count", 0) for summary in summaries)
        for severity in SEVERITIES
    }


def certificate_status(
    artifact: dict[str, Any], expiring_within: timedelta
) -> dict[str, int] | None:
    """Certificate counts by expiry state, from each component's security profile.

    Args:
        artifact: Parsed artifact JSON.
        expiring_within: A certificate that expires within this window counts
            as expiring soon.

    Returns:
        ``{"valid": n, "expiring_soon": n, "expired": n, "undated": n}``, or
        None when no component lists a certificate. ``undated`` counts
        certificates without a readable ``notAfter``.
    """
    certificates = [
        certificate
        for component in artifact.get("components", [])
        for certificate in profile(component, "security").get("certificates") or []
    ]
    if not certificates:
        return None

    counts = {"valid": 0, "expiring_soon": 0, "expired": 0, "undated": 0}
    for certificate in certificates:
        try:
            not_after = datetime.fromisoformat(certificate["notAfter"].replace("Z", "+00:00"))
        except (KeyError, AttributeError, ValueError):
            counts["undated"] += 1
            continue
        if not_after.tzinfo is None:
            not_after = not_after.replace(tzinfo=UTC)
        now = datetime.now(not_after.tzinfo)
        if not_after < now:
            counts["expired"] += 1
        elif not_after < now + expiring_within:
            counts["expiring_soon"] += 1
        else:
            counts["valid"] += 1
    return counts
