# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Read vendor templates that still use sections TechFacts removed.

``tf-generate`` passes every template it loads through these functions, so
a template written for an earlier release produces the same artifact data.
"""

from typing import Any, NamedTuple

from techfacts.models.artifact import ComplianceProfile
from techfacts.validation.file_loaders import is_unfilled, template_profiles

# Keys of the removed top-level ``vulnerability_disclosure`` section and the
# compliance profile field each one moved to. Earlier templates used several
# names for the policy URL, the contact and the PGP key.
_DISCLOSURE_FIELDS: dict[str, str] = {
    "policy_url": "vulnerability_disclosure_policy_url",
    "disclosure_policy_url": "vulnerability_disclosure_policy_url",
    "vdp_url": "vulnerability_disclosure_policy_url",
    "contact_email": "security_contact",
    "contact": "security_contact",
    "pgp_key_id": "pgp_key_id",
    "pgp_key": "pgp_key_id",
    "iso_29147": "iso_29147_compliant",
    "cve_publication_process": "cve_publication_process",
    "coordinated_disclosure_window_days": "coordinated_disclosure_window_days",
    "incident_response_plan_url": "incident_response_plan_url",
    "incident_notification_hours": "incident_notification_hours",
    "patch_sla_critical_hours": "patch_sla_critical_hours",
    "patch_sla_high_hours": "patch_sla_high_hours",
}


def _replaceable(value: Any) -> bool:
    """Whether a compliance value may take the old section's value.

    The old default template carried both sections and shipped
    ``iso_29147_compliant: false`` in the compliance one, so false there
    means "not filled in" as well. In the old section false is an answer.
    """
    return value is False or is_unfilled(value)


def _same(a: Any, b: Any) -> bool:
    """Equal values of the same kind. False and 0 differ, as in the wizard's sameValue."""
    return isinstance(a, bool) == isinstance(b, bool) and a == b


def disclosure_fields(section: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """Map the filled-in values of a removed ``vulnerability_disclosure`` section.

    Returns the values under their compliance profile names, and the keys
    that match no compliance field. A key that already names a compliance
    field keeps its name and wins over an old name for the same field. When
    the section holds several old names for one field, the first one in
    ``_DISCLOSURE_FIELDS`` wins.
    """
    fields: dict[str, Any] = {}
    ignored: list[str] = []
    for key, value in section.items():
        if key in _DISCLOSURE_FIELDS or key.startswith("_") or is_unfilled(value):
            continue  # Old names below; "_comment" notes; nothing to move
        if key in ComplianceProfile.model_fields:
            fields[key] = value
        else:
            ignored.append(key)
    for old_key, new_key in _DISCLOSURE_FIELDS.items():
        value = section.get(old_key)
        if not is_unfilled(value):
            fields.setdefault(new_key, value)
    return fields, ignored


class DisclosureMove(NamedTuple):
    """What ``move_vulnerability_disclosure`` did with the removed section.

    Attributes:
        template: The template without the section.
        moved: Compliance fields that received a value from the section.
        ignored: Keys of the section that match no compliance field.
        conflicts: Compliance fields that kept their value over a different
            value in the section.
        unreadable: The section was not an object of fields, so nothing moved.
    """

    template: dict[str, Any]
    moved: list[str]
    ignored: list[str]
    conflicts: list[str]
    unreadable: bool


def move_vulnerability_disclosure(template: dict[str, Any]) -> DisclosureMove:
    """Move a top-level ``vulnerability_disclosure`` section into the compliance profile.

    The compliance profile sits under ``security_profiles``, or at the top
    level when the template has no ``security_profiles`` object. A field
    the compliance profile already fills in keeps its value; the old default
    template carried both sections, so an empty, false or TODO value there
    takes the value from the old section. The input is not modified.
    """
    if "vulnerability_disclosure" not in template:
        return DisclosureMove(template, [], [], [], unreadable=False)

    upgraded = {k: v for k, v in template.items() if k != "vulnerability_disclosure"}
    legacy = template["vulnerability_disclosure"]
    if not isinstance(legacy, dict):
        return DisclosureMove(upgraded, [], [], [], unreadable=True)

    profiles = template_profiles(upgraded)
    if profiles is not upgraded:
        profiles = upgraded["security_profiles"] = dict(profiles)
    existing = profiles.get("compliance")
    compliance = dict(existing) if isinstance(existing, dict) else {}

    fields, ignored = disclosure_fields(legacy)
    moved: list[str] = []
    conflicts: list[str] = []
    for key, value in fields.items():
        current = compliance.get(key)
        if _same(current, value):
            continue  # Both sections give the same value
        if _replaceable(current):
            compliance[key] = value
            moved.append(key)
        else:
            conflicts.append(key)

    if moved:
        profiles["compliance"] = compliance
    return DisclosureMove(upgraded, moved, ignored, conflicts, unreadable=False)
