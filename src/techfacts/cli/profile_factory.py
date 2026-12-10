# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Schema-driven profile factory for TechFacts artifacts.

This module dynamically builds profile objects from Pydantic schema definitions,
eliminating the need to rewrite CLI code when the schema changes. It introspects
the model structure and intelligently maps discovered data to the correct fields.

Key principles:
- Schema is the source of truth (artifact.py)
- CLI code doesn't hardcode field names
- Discovery data is mapped via semantic matching
- Tier 1/2/3 fields are automatically identified
- Vendor templates can pre-populate any field
"""

from __future__ import annotations

import copy
import math
import re
import types as _types
import warnings
from enum import Enum
from typing import TYPE_CHECKING, Any, Literal, Union, get_args, get_origin

from pydantic import AliasChoices, AnyUrl, BaseModel, TypeAdapter, ValidationError
from pydantic.fields import FieldInfo
from pydantic_core import PydanticUndefinedType

from techfacts.parsers.claim_text import negates_or_defers
from techfacts.validation.file_loaders import (
    is_unfilled,
    parse_yes_no,
    split_answers,
    template_profiles,
)

if TYPE_CHECKING:
    from techfacts.models.artifact import SecurityProfiles, VulnerabilitySummary


def _strip_comments(data: Any) -> Any:
    """Recursively strip '_comment' and '_metadata' keys from dicts/lists.

    Vendor templates use _comment fields for documentation, but Pydantic v2
    rejects unknown fields by default. This strips them at all nesting levels.
    """
    if isinstance(data, dict):
        return {k: _strip_comments(v) for k, v in data.items() if not k.startswith("_")}
    elif isinstance(data, list):
        return [_strip_comments(item) for item in data]
    return data


def _coerce_int(value: Any, strict: bool = False) -> int | None:
    """Coerce a human-readable string to integer.

    Vendor templates commonly contain values like:
    - "443 - could be any port, because it is configurable"
    - "0"
    - "1500"
    - 443

    Strategy: Extract the first integer from the string. With ``strict``,
    the text must hold one whole number: "48 hours" gives 48, while
    "24-48 hours", "0.5" and "1,000" give None. NaN and infinity give None.
    """
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        if not math.isfinite(value) or (strict and not value.is_integer()):
            return None
        return int(value)
    if isinstance(value, str):
        # Extract the first integer from the string
        pattern = r"^\s*(-?\d+)(?![\d.,eE/-])" if strict else r"^\s*(-?\d+)"
        match = re.match(pattern, value)
        if match:
            return int(match.group(1))
    return None


def _coerce_enum(value: str, enum_class: type[Enum]) -> Any:
    """Coerce a human-readable string to an enum value.

    Vendor templates commonly contain annotated enum values like:
    - "STATIC_REQUIRED or DHCP"  → IPAssignmentMethod.STATIC_REQUIRED
    - "NOT_REQUIRED - depends on future needs" → MulticastRequirement.NOT_REQUIRED
    - "NAT_COMPATIBLE" → NATCompatibility.NAT_COMPATIBLE

    Strategy:
    1. Try exact match first (case-insensitive)
    2. Try matching the first token (before ' or ', ' - ', etc.)
    3. Try finding any enum value that appears as a substring
    4. Fall back to the original string (Pydantic will raise a clear error)
    """
    # Get all valid enum values
    valid_values = {e.value: e for e in enum_class}
    valid_values_upper = {v.upper(): e for v, e in valid_values.items()}

    # 1. Exact match (case-insensitive)
    val_upper = value.strip().upper()
    if val_upper in valid_values_upper:
        return valid_values_upper[val_upper].value

    # 2. Try first token before common annotation separators
    # Split on: ' or ', ' - ', ' – ', ' (', comma
    first_token = (
        re.split(r"\s+or\s+|\s*[-–—]\s+|\s*\(|\s*,\s*", value, maxsplit=1)[0].strip().upper()
    )
    if first_token in valid_values_upper:
        return valid_values_upper[first_token].value

    # 3. Try finding any enum value as a substring (longest match first)
    sorted_values = sorted(valid_values_upper.keys(), key=len, reverse=True)
    for enum_val in sorted_values:
        if enum_val in val_upper:
            return valid_values_upper[enum_val].value

    # 4. Fall back to original string — Pydantic will give a clear error
    return value


def _coerce_literal(value: str, literal_values: tuple[Any, ...], claim: bool = False) -> Any:
    """Coerce a human-readable string to a Literal value.

    Similar to _coerce_enum but for Literal[...] string types.
    Handles common template variations:
    - Case differences: "TLS Server" -> "tls_server"
    - Space/dash to underscore: "In Transit" -> "in_transit"
    - Parenthetical suffixes: "CLI (SSH)" -> "cli_ssh"

    Strategy:
    1. Exact match (case-sensitive, as Literals are)
    2. With ``claim``, text that negates or defers ("Not certified",
       "IEC 62443 (pending)") stays as written
    3. Normalize: lowercase, spaces and dashes to underscores, with the
       parenthetical kept as words or stripped
    4. Case-insensitive match
    5. Substring match (longest literal value found in the normalized
       input: "IEC 62443-4-1" holds "iec_62443"), unless the text
       negates or defers: "No automatic updates" is not "automatic".
       With ``claim`` the text must start with the value as a whole word,
       so "Self-certified" and "Uncertified" are not "certified".
    6. Fall back to original string

    Args:
        value: The vendor's answer.
        literal_values: The values the field accepts.
        claim: The value is a claim the vendor makes (claims-only profile).
    """
    str_values = [v for v in literal_values if isinstance(v, str)]
    if not str_values:
        return value

    val = value.strip()

    # 1. Exact match
    if val in str_values:
        return val

    # 2. A claim needs a plain statement: the parenthetical in
    # "IEC 62443 (pending)" would be stripped below
    if claim and negates_or_defers(val):
        return value

    # 3. Normalize: lowercase, replace spaces/dashes with underscore
    normalized = re.sub(r"[\s\-]+", "_", val).lower()
    # Incorporate parenthetical content: "CLI (SSH)" -> "cli_ssh"
    normalized_parens_as_space = re.sub(r"[()]+", " ", val)
    normalized_parens_as_space = (
        re.sub(r"[\s\-]+", "_", normalized_parens_as_space).lower().strip("_")
    )
    # Strip parenthetical content entirely: "CLI (SSH)" -> "cli"
    normalized_no_parens = re.sub(r"\s*\(.*?\)\s*", "", val)
    normalized_no_parens = re.sub(r"[\s\-]+", "_", normalized_no_parens).lower().strip("_")

    for lit_val in str_values:
        if normalized == lit_val:
            return lit_val
        if normalized_parens_as_space == lit_val:
            return lit_val
        if normalized_no_parens == lit_val:
            return lit_val

    # 4. Case-insensitive match
    val_lower = val.lower()
    for lit_val in str_values:
        if val_lower == lit_val.lower():
            return lit_val

    # 5. Substring match (longest literal value first), in the normalized
    # text: "IEC 62443-4-1" holds "iec_62443". The value named in a
    # negation is the one the vendor rules out.
    if negates_or_defers(val):
        return value
    sorted_vals = sorted(str_values, key=len, reverse=True)
    for lit_val in sorted_vals:
        lit_normalized = re.sub(r"[\s\-]+", "_", lit_val).lower()
        if claim:
            # "Certified by TUV SUD" leads with the claim as a whole word
            rest = normalized[len(lit_normalized) :]
            if normalized.startswith(lit_normalized) and not rest[:1].isalnum():
                return lit_val
        elif lit_normalized in normalized:
            return lit_val

    # 6. Fall back: Pydantic will give a clear error
    return value


def _resolve_annotation(annotation: Any) -> Any:
    """Resolve a type annotation, handling Optional[X], Union[X, None], and X | None.

    Returns the 'real' type, stripping Optional/Union wrappers.
    Handles both typing.Union (all Python versions) and types.UnionType
    (Python 3.10+ ``X | None`` syntax, which produces a different origin).
    """
    # Python 3.10+: `X | None` produces types.UnionType, not typing.Union.
    # get_origin() returns types.UnionType for these, so the Union check below
    # misses them. Handle explicitly first.
    if isinstance(annotation, _types.UnionType):
        args = [a for a in annotation.__args__ if a is not type(None)]
        if len(args) == 1:
            return args[0]
        return annotation

    origin = get_origin(annotation)

    # Handle Union types (includes Optional[X] which is Union[X, None])
    if origin is Union:
        union_args = get_args(annotation)
        # Filter out NoneType
        non_none_args = [a for a in union_args if a is not type(None)]
        if len(non_none_args) == 1:
            return non_none_args[0]
        # Multiple non-None types — return as-is
        return annotation

    return annotation


def _is_url_type(annotation: Any) -> bool:
    """Whether a resolved annotation is a Pydantic URL type such as ``HttpUrl``."""
    return isinstance(annotation, type) and issubclass(annotation, AnyUrl)


def _sanitize_url(key: str, value: str, url_type: type[AnyUrl], field_info: FieldInfo) -> Any:
    """Return ``value`` if it parses as ``url_type``, else None for an optional field.

    A placeholder such as "URL to your disclosure policy" in one optional URL
    field would otherwise make Pydantic reject the whole profile.
    """
    if field_info.default is not None:
        return value  # Required or non-None default: let Pydantic report the error
    if not value.strip() or value.strip().upper().startswith("TODO"):
        return None  # Not filled in yet: nothing to warn about
    try:
        TypeAdapter(url_type).validate_python(value)
    except ValidationError:
        warnings.warn(
            f"Field '{key}': {value!r} is not a valid URL. Leaving the field empty.",
            UserWarning,
            stacklevel=4,
        )
        return None
    return value


def _short_repr(value: Any, limit: int = 80) -> str:
    """``repr(value)`` cut to ``limit`` characters for a warning message."""
    text = repr(value)
    return text if len(text) <= limit else text[: limit - 3] + "..."


# Template keys the factory reads to decide whether to build a profile. They
# name no field, so unknown_template_keys skips them.
_CONTROL_KEYS = frozenset({"contains_ai_ml", "contains_ai/ml"})


def kernel_flags_from_rows(rows: list[Any]) -> dict[str, Any] | None:
    """The Kernel Hardening table as SecurityProfile.kernel_hardening_flags.

    The wizard and the Markdown template list flags as rows (flag, enabled,
    notes); the model stores an object keyed by flag. A list there failed
    validation and dropped the whole security profile. Each row with a flag
    name and a yes or no becomes {"enabled": bool}, plus its notes; a row
    without a clear answer makes no claim.
    """
    flags: dict[str, Any] = {}
    for row in rows:
        if not isinstance(row, dict):
            continue
        name, enabled = row.get("flag"), parse_yes_no(row.get("enabled"))
        if not isinstance(name, str) or is_unfilled(name) or enabled is None:
            continue
        flag: dict[str, Any] = {"enabled": enabled}
        notes = row.get("notes")
        if isinstance(notes, str) and not is_unfilled(notes):
            flag["notes"] = notes
        flags[name.strip()] = flag
    return flags or None


def _field_keys(model_fields: dict[str, FieldInfo]) -> dict[str, str]:
    """Map each key a template may use for a field to the field name.

    A field is known by its name, its alias and each validation alias, so
    ``default_credentials_present`` in a template finds
    ``SecurityProfile.default_credentials_exist``.
    """
    keys: dict[str, str] = {}
    for name, info in model_fields.items():
        names = [name]
        if info.alias:
            names.append(info.alias)
        if isinstance(info.validation_alias, str):
            names.append(info.validation_alias)
        elif isinstance(info.validation_alias, AliasChoices):
            names.extend(c for c in info.validation_alias.choices if isinstance(c, str))
        for key in names:
            keys.setdefault(key, name)
    return keys


def _model_in(annotation: Any) -> type[BaseModel] | None:
    """The model an annotation holds, through Optional, list and dict."""
    if isinstance(annotation, type) and issubclass(annotation, BaseModel):
        return annotation
    for arg in get_args(annotation):
        found = _model_in(arg)
        if found is not None:
            return found
    return None


def _unknown_keys(data: Any, model: type[BaseModel], path: str) -> list[str]:
    """Keys under ``path`` that name no field of ``model``, at every depth."""
    if not isinstance(data, dict):
        return []
    keys = _field_keys(model.model_fields)
    found = []
    for key, value in data.items():
        if key.startswith("_") or key in _CONTROL_KEYS:
            continue
        if key not in keys:
            found.append(f"{path}.{key}")
            continue
        nested = _model_in(model.model_fields[keys[key]].annotation)
        if nested is None:
            continue
        items = value if isinstance(value, list) else [value]
        suffix = "[]" if isinstance(value, list) else ""
        for item in items:
            found.extend(_unknown_keys(item, nested, f"{path}.{key}{suffix}"))
    return found


def unknown_template_keys(profiles: dict[str, Any]) -> list[str]:
    """Keys in the template's profile sections that name no profile field.

    The profile models ignore extra keys, so the artifact leaves out each
    answer listed here. Paths read ``security.has_tpm`` or
    ``connectivity.network_requirements[].port``. A section name that is
    not a profile is skipped: a template without a security_profiles object
    lists its profiles beside product_identity and the other sections.
    """
    from techfacts.models.artifact import SecurityProfiles

    fields = _field_keys(SecurityProfiles.model_fields)
    found = []
    for name, data in profiles.items():
        if name in fields:
            model = _model_in(SecurityProfiles.model_fields[fields[name]].annotation)
            if model is not None:
                found.extend(_unknown_keys(data, model, name))
    return sorted(set(found))


def _allows_none(field_info: FieldInfo) -> bool:
    """Whether the field's type includes None (``X | None`` or ``Optional[X]``)."""
    return type(None) in get_args(field_info.annotation)


def _optional_yes_no(key: str, value: Any) -> bool | None:
    """Read a yes or no answer for a field that the vendor may leave undeclared.

    Any other answer, such as "TBD" or "Planned", leaves the field undeclared
    with a warning, so it never counts as yes. A blank or TODO answer leaves it
    undeclared without one.
    """
    answer = parse_yes_no(value)
    if answer is None and not is_unfilled(value):
        warnings.warn(
            f"Field '{key}': {value!r} is not a yes or no answer. Leaving the field undeclared.",
            UserWarning,
            stacklevel=4,
        )
    return answer


def _sanitize_template_data(
    data: dict[str, Any],
    model_fields: dict[str, FieldInfo],
    strict: bool = False,
) -> dict[str, Any]:
    """Sanitize vendor template data before Pydantic model construction.

    Handles the mismatch between human-authored vendor questionnaires and strict
    Pydantic v2 validation. Vendor templates are documentation-friendly JSON
    with _comment annotations, string booleans, annotated numbers, etc.

    Operations performed:
    1. Strip '_comment' and '_metadata' keys (recursively, all nesting levels)
    2. Coerce string booleans ("True", "false - not supported") → actual booleans,
       from a clear yes or no only (``parse_yes_no``). A field that can be None
       leaves "TBD" undeclared with a warning; any other field keeps "TBD" as
       written for Pydantic to reject. Unclear text never counts as yes.
    3. Coerce string integers ("443 - configurable") → actual integers
    4. Preserve string annotations as-is for string fields
    5. Empty an optional URL field whose value does not parse, with a warning
    6. Split text given for a list of text on commas ("TLSv1.2, TLSv1.3")
    7. Recursively sanitize nested dicts and lists

    A key may name the field, its alias or a validation alias.

    Args:
        data: Vendor template data dictionary
        model_fields: Pydantic model's field definitions for type introspection
        strict: Read a boolean only from a clear yes or no answer
            (``parse_yes_no``) and a number only from one whole number
            (``_coerce_int``). Any other answer, such as "Planned" or
            "24-48 hours", stays as written for Pydantic to reject.

    Returns:
        Sanitized data dictionary ready for Pydantic construction
    """
    # Step 1: Strip _comment keys recursively
    cleaned = _strip_comments(data)
    field_keys = _field_keys(model_fields)

    # Step 2: Type-coerce values based on Pydantic schema expectations
    result = {}
    for key, value in cleaned.items():
        if key not in field_keys:
            # Unknown field: keep it for Pydantic. The profile models ignore
            # extra keys; build_from_inventory warns about the template's.
            result[key] = value
            continue

        field_info = model_fields[field_keys[key]]
        expected_type = _resolve_annotation(field_info.annotation)

        if strict and (
            is_unfilled(value)
            or (expected_type is str and isinstance(value, str) and parse_yes_no(value) is False)
        ):
            # A claim left as "TODO", "TBD" or "unknown", or text that says no
            # ("No", "None", "N/A" for a security contact), is no claim at all
            continue

        # Coerce based on expected type
        if expected_type is bool and not isinstance(value, bool):
            if strict:
                answer = parse_yes_no(value)
                result[key] = value if answer is None else answer
            elif _allows_none(field_info):
                result[key] = _optional_yes_no(key, value)
            else:
                # A field with a default reads only a clear yes or no. An
                # unfilled answer leaves the default, as a missing key does.
                # Other text ("TBD", "Planned") stays as written, so Pydantic
                # rejects the profile instead of reading the text as yes.
                answer = parse_yes_no(value)
                if answer is not None:
                    result[key] = answer
                elif not is_unfilled(value):
                    result[key] = value
        elif expected_type is int and not isinstance(value, int):
            coerced = _coerce_int(value, strict)
            if coerced is not None:
                result[key] = coerced
            elif isinstance(value, str) and value.strip().lower() in (
                "na",
                "n/a",
                "none",
                "null",
                "",
            ):
                # N/A or None string for an int field: None if the field allows it.
                if _allows_none(field_info):
                    result[key] = None
                else:
                    result[key] = 0  # Non-optional int: default to 0
            else:
                result[key] = value  # Let Pydantic give a clear error
        elif expected_type is float and not isinstance(value, (int, float)):
            try:
                match = re.match(r"^\s*(-?\d+\.?\d*)", str(value))
                result[key] = float(match.group(1)) if match else value
            except (ValueError, AttributeError):
                result[key] = value
        elif (
            isinstance(expected_type, type)
            and issubclass(expected_type, Enum)
            and isinstance(value, str)
        ):
            # Enum coercion: vendor may provide annotated values like
            # "STATIC_REQUIRED or DHCP" or "NOT_REQUIRED - depends on future needs"
            result[key] = _coerce_enum(value, expected_type)
        elif get_origin(expected_type) is Literal and isinstance(value, str):
            # Literal coercion: vendor may use human-readable labels like
            # "TLS Server" instead of "tls_server" or "In Transit" instead of "in_transit"
            literal_values = get_args(expected_type)
            coerced = _coerce_literal(value, literal_values, claim=strict)
            if (
                strict
                and coerced not in literal_values
                and not isinstance(field_info.default, PydanticUndefinedType)
            ):
                # Claims-only profile: could not map to any valid Literal value,
                # so use the field default. This handles legacy wizard output
                # ("BASIC" for assurance_level). Elsewhere the default can be a
                # stronger claim than the answer (validation_mode "disabled"
                # would become "full_chain"), so the value stays as written for
                # Pydantic to reject.
                warnings.warn(
                    f"Field '{key}': could not coerce {value!r} to any valid Literal value "
                    f"{literal_values!r}. Using field default {field_info.default!r}.",
                    UserWarning,
                    stacklevel=3,
                )
                result[key] = field_info.default
            else:
                result[key] = coerced
        elif get_origin(expected_type) is list and isinstance(value, str):
            # List coercion: vendor may write "[443] - could be any port"
            # or "443, 80" instead of [443, 80]
            list_args = get_args(expected_type)
            item_type = list_args[0] if list_args else str
            extracted_ints = re.findall(r"\d+", value)
            if item_type is int and extracted_ints:
                result[key] = [int(x) for x in extracted_ints]
            elif item_type is str:
                # "TLSv1.2, TLSv1.3", as md_parser reads a list. Text would
                # fail the list type and drop the whole profile.
                items = split_answers(value)
                result[key] = items or (None if _allows_none(field_info) else [])
            else:
                result[key] = value
        elif isinstance(value, str) and _is_url_type(expected_type):
            result[key] = _sanitize_url(key, value, expected_type, field_info)
        elif isinstance(value, dict):
            # Recursively sanitize nested dicts (e.g., time_sync_config, dhcp_options)
            # Check if the expected type is a Pydantic model
            resolved = _resolve_annotation(field_info.annotation)
            if isinstance(resolved, type) and issubclass(resolved, BaseModel):
                nested_fields = resolved.model_fields
                result[key] = _sanitize_template_data(value, nested_fields, strict)
            else:
                # Generic dict — just strip _comments
                result[key] = _strip_comments(value)
        elif isinstance(value, list):
            # Recursively sanitize list items
            sanitized_list = []
            # Determine list item type for Literal coercion.
            # e.g. list[Literal["iec_62443", ...]] → item_annotation = Literal["iec_62443", ...]
            resolved_list_ann = _resolve_annotation(field_info.annotation)
            list_item_args = get_args(resolved_list_ann)
            item_annotation = list_item_args[0] if list_item_args else None
            item_literal_values: tuple[Any, ...] | None = (
                get_args(item_annotation)
                if item_annotation is not None and get_origin(item_annotation) is Literal
                else None
            )
            for item in value:
                if isinstance(item, dict):
                    # Try to determine the list item's Pydantic model type
                    list_item_model = _get_list_item_model(field_info.annotation)
                    if list_item_model and issubclass(list_item_model, BaseModel):
                        row = _sanitize_template_data(item, list_item_model.model_fields, strict)
                        # A claims-only profile drops a rejected row on its own
                        sanitized_list.append(
                            row if strict else _blank_required_text(row, list_item_model)
                        )
                    else:
                        sanitized_list.append(_strip_comments(item))
                elif isinstance(item, str) and item_literal_values:
                    # Coerce human-readable strings to their Literal equivalents.
                    # e.g. "IEC 62443" → "iec_62443", "NIST 800-53" → "nist_800_53"
                    sanitized_list.append(_coerce_literal(item, item_literal_values, claim=strict))
                else:
                    sanitized_list.append(item)
            result[key] = sanitized_list
        else:
            result[key] = value

    return result


def _blank_required_text(row: dict[str, Any], model: type[BaseModel]) -> dict[str, Any]:
    """The row with "" for each required text field it lacks.

    A row the vendor left partly unanswered, such as a network rule whose
    purpose is still TODO, then stays in its list: the artifact shows the
    blank, and the checkers report it. Without this the row fails validation
    and the whole profile goes with it, every other row included.
    """
    keys = _field_keys(model.model_fields)
    present = {keys[key] for key in row if key in keys}
    blanks = {
        field.alias or name: ""
        for name, field in model.model_fields.items()
        if field.is_required()
        and name not in present
        and _resolve_annotation(field.annotation) is str
    }
    return {**row, **blanks} if blanks else row


def _get_list_item_model(annotation: Any) -> type | None:
    """Extract the item model type from a List[X] annotation.

    E.g., List[NetworkRequirement] → NetworkRequirement
          Optional[List[LogDestination]] → LogDestination
    """
    # Unwrap Optional first
    resolved = _resolve_annotation(annotation)
    origin = get_origin(resolved)

    if origin is list:
        args = get_args(resolved)
        if args and len(args) == 1:
            item_type = args[0]
            # Unwrap Optional item type too
            item_type = _resolve_annotation(item_type)
            if isinstance(item_type, type):
                return item_type
    return None


def validate_vendor_template(
    template: dict[str, Any], profile_class: type[BaseModel], profile_name: str
) -> tuple[bool, list[str]]:
    """
    Validate that vendor template fields match the profile schema.

    Args:
        template: The vendor template data for a specific profile
        profile_class: The Pydantic model class (e.g., ConnectivityProfile)
        profile_name: Human-readable profile name for error messages

    Returns:
        Tuple of (is_valid, error_messages)
        - is_valid: True if all fields are valid
        - error_messages: List of validation errors (empty if valid)

    Example:
        >>> from techfacts.models.artifact import ConnectivityProfile
        >>> template = {'ingress_rules': [], 'invalid_field': 'test'}
        >>> valid, errors = validate_vendor_template(template, ConnectivityProfile, 'connectivity')
        >>> if not valid:
        ...     print(f"Template errors: {errors}")
    """
    errors = []

    # Check for unknown fields
    schema_fields = set(profile_class.model_fields.keys())
    template_fields = set(template.keys())
    unknown_fields = template_fields - schema_fields

    if unknown_fields:
        errors.append(
            f"{profile_name} template contains unknown fields: {', '.join(sorted(unknown_fields))}"
        )

    # Try to construct the profile to check type validity
    try:
        # Attempt to instantiate with template data
        profile_class(**template)
    except ValidationError as e:
        for error in e.errors():
            field_path = ".".join(str(loc) for loc in error["loc"])
            errors.append(
                f"{profile_name}.{field_path}: {error['msg']} (got type: {error.get('type', 'unknown')})"
            )

    return len(errors) == 0, errors


def validate_full_template(template: dict[str, Any]) -> tuple[bool, dict[str, list[str]]]:
    """
    Validate entire vendor template against all profile schemas.

    Args:
        template: Complete vendor template with profile sections

    Returns:
        Tuple of (is_valid, errors_by_profile)
        - is_valid: True if all profiles are valid
        - errors_by_profile: Dict mapping profile names to error lists

    Example:
        >>> template = {
        ...     'connectivity': {'ingress_rules': []},
        ...     'security': {'auth_methods': ['invalid']},
        ...     'lifecycle': {'unknown_field': 'test'}
        ... }
        >>> valid, errors = validate_full_template(template)
        >>> for profile, errs in errors.items():
        ...     print(f"{profile}: {errs}")
    """
    from techfacts.models.artifact import (
        AITransparencyProfile,
        CloudProfile,
        ComplianceProfile,
        ConnectivityProfile,
        LifecycleProfile,
        NetworkInfrastructure,
        ObservabilityProfile,
        PhysicalProfile,
        SecurityProfile,
    )

    profile_classes: dict[str, type[BaseModel]] = {
        "connectivity": ConnectivityProfile,
        "security": SecurityProfile,
        "physical": PhysicalProfile,
        "observability": ObservabilityProfile,
        "lifecycle": LifecycleProfile,
        "cloud": CloudProfile,
        "ai_transparency": AITransparencyProfile,
        "compliance": ComplianceProfile,
        "network_infrastructure": NetworkInfrastructure,
    }

    all_errors: dict[str, list[str]] = {}
    overall_valid = True

    for profile_name, profile_data in template.items():
        if profile_name not in profile_classes:
            # Skip non-profile fields (like product_identity, vendor_governance)
            continue

        if not isinstance(profile_data, dict):
            all_errors[profile_name] = [
                f"Profile data must be a dictionary, got {type(profile_data).__name__}"
            ]
            overall_valid = False
            continue

        profile_class = profile_classes[profile_name]
        is_valid, errors = validate_vendor_template(profile_data, profile_class, profile_name)

        if not is_valid:
            all_errors[profile_name] = errors
            overall_valid = False

    return overall_valid, all_errors


class ProfileBuilder:
    """
    Schema-driven builder that constructs profile objects from discovery data.

    Usage:
        builder = ProfileBuilder(ConnectivityProfile)
        profile = builder.build(
            discovered_data=inventory,
            vendor_template=template.get('connectivity'),
            field_mappings={'listening_ports': 'ingress_rules'}
        )
    """

    def __init__(self, profile_class: type[BaseModel], claims_only: bool = False) -> None:
        """Initialize builder with a Pydantic profile model class.

        Args:
            profile_class: The profile model to build.
            claims_only: Set this for a profile in which every value is a
                claim the vendor makes (ComplianceProfile), so leaving a value
                out can only remove a claim. The builder then reads a yes or
                no only from a clear answer, takes a number only as a number
                (``true`` is not 1 day), and drops each value the schema
                rejects, with a warning, instead of the whole profile. Leave
                it off for a profile that describes exposure, such as ports,
                radios or remote access: there a dropped value would hide
                exposure, so the profile stays all-or-nothing.
        """
        self.profile_class = profile_class
        self.claims_only = claims_only
        self.model_name = profile_class.__name__
        self.fields = profile_class.model_fields

        # Analyze schema to understand structure
        self._analyze_schema()

    def _analyze_schema(self) -> None:
        """Introspect the Pydantic model to understand its structure."""
        self.tier_1_fields: list[str] = []
        self.tier_2_fields: list[str] = []
        self.tier_3_fields: list[str] = []
        self.required_fields: list[str] = []
        self.field_types: dict[str, Any] = {}

        for field_name, field_info in self.fields.items():
            # Get field metadata
            self.field_types[field_name] = field_info.annotation

            # Check if required
            if field_info.is_required():
                self.required_fields.append(field_name)

            # Determine tier from json_schema_extra
            extra = field_info.json_schema_extra or {}
            if isinstance(extra, dict):
                tier = extra.get("tier", "core")
                if tier in ["core", "tier1", "tier_1"]:
                    self.tier_1_fields.append(field_name)
                elif tier in ["extended", "tier2", "tier_2"]:
                    self.tier_2_fields.append(field_name)
                elif tier in ["advanced", "tier3", "tier_3"]:
                    self.tier_3_fields.append(field_name)

    def build(
        self,
        discovered_data: Any | None = None,
        vendor_template: dict[str, Any] | None = None,
        field_mappings: dict[str, str] | None = None,
        tier_level: int = 3,
    ) -> BaseModel | None:
        """
        Build a profile instance from available data sources.

        Args:
            discovered_data: SystemInventory or similar discovery object
            vendor_template: Pre-filled data from vendor (takes precedence)
            field_mappings: Map discovery field names to schema field names
            tier_level: Maximum tier to populate (1=core only, 2=+extended, 3=all)

        Returns:
            Profile instance, or None if no data is available or the data
            cannot form a profile. With ``claims_only``, a value the schema
            rejects is dropped with a warning and the rest of the profile stays.
        """
        field_mappings = field_mappings or {}
        profile_data: dict[str, Any] = {}

        # Priority 1: Vendor template (vendor knows product intent best)
        if vendor_template:
            profile_data.update(vendor_template)

        # Priority 2: BOM data (artifact composition and dependencies)
        if discovered_data:
            for schema_field, discovery_field in field_mappings.items():
                if hasattr(discovered_data, discovery_field):
                    value = getattr(discovered_data, discovery_field)
                    if value is not None and schema_field not in profile_data:
                        # Transform value if needed
                        profile_data[schema_field] = self._transform_value(schema_field, value)

        # Filter by tier level ONLY if no vendor template provided
        # If vendor provides exhaustive data, preserve ALL fields regardless of tier
        # Rationale: Vendor knows their product best - don't silently drop their provided data
        if tier_level < 3 and not vendor_template:
            allowed_fields = set(self.tier_1_fields)
            if tier_level >= 2:
                allowed_fields.update(self.tier_2_fields)
            profile_data = {
                k: v
                for k, v in profile_data.items()
                if k in allowed_fields or k in self.required_fields
            }

        # Only create profile if we have meaningful data
        if not profile_data:
            return None

        # Sanitize vendor template data before Pydantic construction.
        # Vendor templates are human-authored questionnaires that commonly contain:
        # 1. "_comment" annotation fields (for documentation)
        # 2. String values where booleans are expected ("True", "false - not yet")
        # 3. String values where integers are expected ("443 - configurable")
        # 4. Annotated values with human context ("N/A - OS-level")
        # Pydantic v2 strict validation rejects all of these, silently dropping profiles.
        profile_data = _sanitize_template_data(profile_data, self.fields, self.claims_only)

        # Ensure required fields have defaults if missing
        for req_field in self.required_fields:
            if req_field not in profile_data:
                profile_data[req_field] = self._get_safe_default(req_field)

        try:
            return self._validate(profile_data)
        except ValidationError as e:
            if self.claims_only:
                profile = self._build_without_rejected_values(profile_data, e)
                if profile is not None:
                    return profile
            error: Exception = e
        except Exception as e:
            error = e
        warnings.warn(
            f"Could not build {self.model_name}: {error}",
            UserWarning,
            stacklevel=2,
        )
        return None

    def _validate(self, data: dict[str, Any]) -> BaseModel:
        """Construct the profile. A claims-only profile accepts each value only in its field's type."""
        return self.profile_class.model_validate(data, strict=True if self.claims_only else None)

    def _build_without_rejected_values(
        self, data: dict[str, Any], error: ValidationError
    ) -> BaseModel | None:
        """Build the profile again without the values Pydantic rejected.

        A rejected list item leaves its list. Any other rejected value takes
        its whole field with it. Returns None, without warning about dropped
        values, when an error does not point at an optional field of this
        model or when the remaining values still fail. Only claims-only
        profiles come here (see ``__init__``).
        """
        field_names = _field_keys(self.fields)

        rejected_fields: dict[str, str] = {}
        rejected_items: dict[str, dict[int, str]] = {}
        for problem in error.errors():
            loc = problem["loc"]
            key = loc[0] if loc else None
            if not isinstance(key, str) or key not in data or key not in field_names:
                return None  # A model-level or unknown-key error
            detail = ".".join(str(part) for part in loc[2:])
            reason = f"{detail}: {problem['msg']}" if detail else problem["msg"]
            if len(loc) > 1 and isinstance(loc[1], int) and isinstance(data[key], list):
                rejected_items.setdefault(key, {}).setdefault(loc[1], reason)
            elif field_names[key] in self.required_fields:
                return None
            else:
                rejected_fields.setdefault(key, reason)

        kept = dict(data)
        notes: dict[str, str] = {}
        for key, reason in rejected_fields.items():
            del kept[key]
            notes[key] = f"{_short_repr(data[key])} ({reason})"
        for key, items in rejected_items.items():
            if key in rejected_fields:
                continue
            kept[key] = [value for index, value in enumerate(data[key]) if index not in items]
            by_reason: dict[str, list[str]] = {}
            for index, reason in sorted(items.items()):
                by_reason.setdefault(reason, []).append(_short_repr(data[key][index]))
            notes[key] = "; ".join(
                f"{', '.join(values)} ({reason})" for reason, values in by_reason.items()
            )

        try:
            profile = self._validate(kept)
        except Exception:
            return None
        for key, note in notes.items():
            warnings.warn(
                f"{self.model_name} field '{key}': dropped {note}.",
                UserWarning,
                stacklevel=3,
            )
        return profile

    def _transform_value(self, field_name: str, value: Any) -> Any:
        """Transform discovered value to match schema expectations."""
        field_type: Any = self.field_types.get(field_name)

        # Handle list transformations
        if hasattr(field_type, "__origin__") and field_type.__origin__ is list:
            if not isinstance(value, list):
                return [value]
            return value

        # Handle dict transformations
        if hasattr(field_type, "__origin__") and field_type.__origin__ is dict:
            if not isinstance(value, dict):
                return {}
            return value

        # String conversions
        if field_type is str and not isinstance(value, str):
            return str(value)

        # Boolean conversions
        if field_type is bool and not isinstance(value, bool):
            return bool(value)

        return value

    def _get_safe_default(self, field_name: str) -> Any:
        """Get a safe default value for a required field."""
        field_type: Any = self.field_types.get(field_name)

        # Check if Optional - if so, None is valid
        if hasattr(field_type, "__origin__"):
            if field_type.__origin__ is type(None) or (
                hasattr(field_type, "__args__") and type(None) in field_type.__args__
            ):
                return None

        # Safe defaults by type
        if field_type is str:
            return ""
        elif field_type is bool:
            return False
        elif field_type is int:
            return 0
        elif hasattr(field_type, "__origin__") and field_type.__origin__ is list:
            return []
        elif hasattr(field_type, "__origin__") and field_type.__origin__ is dict:
            return {}

        return None


def _object_sections(template: dict[str, Any], names: tuple[str, ...]) -> dict[str, Any]:
    """Return a copy of ``template`` without the ``names`` sections that are not objects.

    A profile section holds an object of fields. Null, text or a list there
    cannot form a profile, so the copy leaves the section out; BOM data can
    still form the profile. A value other than null also gets a warning.
    """
    kept = dict(template)
    for name in names:
        if name not in kept or isinstance(kept[name], dict):
            continue
        value = kept.pop(name)
        if value is not None:
            warnings.warn(
                f"Profile section '{name}': {_short_repr(value)} is not an object of fields. "
                "Ignoring the section.",
                UserWarning,
                stacklevel=3,
            )
    return kept


class SecurityProfilesFactory:
    """
    High-level factory for building complete SecurityProfiles container.

    This factory automates the construction of TechFacts security profiles from
    system discovery data and vendor templates. It intelligently merges data sources,
    enforces tier boundaries, and validates template structure.

    **Features:**
    - Schema-driven: Adapts automatically to schema changes
    - Tier-aware: Respects Tier 1/2/3 boundaries
    - Validation: Checks vendor templates for correctness
    - Priority merging: vendor_template > discovered_data
    - Type-safe: Pydantic validation throughout

    **Usage:**
        >>> factory = SecurityProfilesFactory()
        >>> profiles = factory.build_from_inventory(
        ...     inventory=system_inventory,
        ...     vendor_template=template,
        ...     tier_level=2,  # Core + Extended only
        ...     validate_template=True  # Check template first
        ... )

    **Tier Levels:**
    - tier_level=1: Core fields only (minimal, required data)
    - tier_level=2: Core + Extended fields (recommended)
    - tier_level=3: All fields including Advanced (complete)
    """

    def __init__(self) -> None:
        """Initialize factory with all v1.0 profile builders."""
        from techfacts.models.artifact import (
            AITransparencyProfile,
            CloudProfile,
            ComplianceProfile,
            ConnectivityProfile,
            LifecycleProfile,
            ObservabilityProfile,
            PhysicalProfile,
            SecurityProfile,
            SecurityProfiles,
        )

        self.builders = {
            "connectivity": ProfileBuilder(ConnectivityProfile),
            "security": ProfileBuilder(SecurityProfile),
            "physical": ProfileBuilder(PhysicalProfile),
            "observability": ProfileBuilder(ObservabilityProfile),
            "lifecycle": ProfileBuilder(LifecycleProfile),
            "cloud": ProfileBuilder(CloudProfile),
            "ai_transparency": ProfileBuilder(AITransparencyProfile),
            # Every compliance field is a claim: a rejected value drops alone
            "compliance": ProfileBuilder(ComplianceProfile, claims_only=True),
        }
        self.container_class = SecurityProfiles

    def build_from_inventory(
        self,
        inventory: Any,
        vendor_template: dict[str, Any] | None = None,
        tier_level: int = 2,
        validate_template: bool = False,
    ) -> SecurityProfiles:
        """
        Build complete SecurityProfiles from discovery + vendor data.

        Args:
            inventory: SystemInventory with discovered data
            vendor_template: Vendor-provided template (optional)
            tier_level: 1=Core only, 2=+Extended (default), 3=+Advanced
            validate_template: If True, validate template against schema first (disabled by default for flexibility)

        Returns:
            SecurityProfiles instance with all available profiles

        Raises:
            ValueError: If validate_template=True and template has errors
        """
        vendor_template = vendor_template or {}

        # Validate vendor template if requested
        if validate_template and vendor_template:
            is_valid, errors = validate_full_template(vendor_template)
            if not is_valid:
                error_msg = "Vendor template validation failed:\n"
                for profile, errs in errors.items():
                    error_msg += f"  {profile}:\n"
                    for err in errs:
                        error_msg += f"    - {err}\n"
                raise ValueError(error_msg)

        vendor_template = _object_sections(
            vendor_template, (*self.builders, "network_infrastructure")
        )
        unknown = unknown_template_keys(vendor_template)
        if unknown:
            warnings.warn(
                f"The artifact leaves out {len(unknown)} template "
                f"{'key' if len(unknown) == 1 else 'keys'} that name no profile field: "
                f"{', '.join(unknown)}",
                UserWarning,
                stacklevel=2,
            )
        profiles = {}

        # Build each profile using its dedicated builder
        profiles["connectivity"] = self._build_connectivity(
            inventory, vendor_template.get("connectivity"), tier_level
        )

        profiles["security"] = self._build_security(
            inventory, vendor_template.get("security"), tier_level
        )

        profiles["observability"] = self._build_observability(
            inventory, vendor_template.get("observability"), tier_level
        )

        profiles["lifecycle"] = self._build_lifecycle(
            inventory, vendor_template.get("lifecycle"), tier_level
        )

        # Optional profiles from BOM data or vendor template
        # Physical profile from HBOM
        if hasattr(inventory, "profile_data") and inventory.profile_data:
            bom_physical = inventory.profile_data.get("physical", {})
            if bom_physical:
                template_physical = vendor_template.get("physical", {})
                merged_physical = {**bom_physical, **template_physical}  # Template overrides BOM
                profiles["physical"] = self.builders["physical"].build(
                    vendor_template=merged_physical, tier_level=tier_level
                )
            elif "physical" in vendor_template:
                profiles["physical"] = self.builders["physical"].build(
                    vendor_template=vendor_template["physical"], tier_level=tier_level
                )
        elif "physical" in vendor_template:
            profiles["physical"] = self.builders["physical"].build(
                vendor_template=vendor_template["physical"], tier_level=tier_level
            )

        # Cloud profile from SaaSBOM
        if hasattr(inventory, "profile_data") and inventory.profile_data:
            bom_cloud = inventory.profile_data.get("cloud", {})
            if bom_cloud:
                template_cloud = vendor_template.get("cloud", {})
                merged_cloud = {**bom_cloud, **template_cloud}  # Template overrides BOM
                profiles["cloud"] = self.builders["cloud"].build(
                    vendor_template=merged_cloud, tier_level=tier_level
                )
            elif "cloud" in vendor_template:
                profiles["cloud"] = self.builders["cloud"].build(
                    vendor_template=vendor_template["cloud"], tier_level=tier_level
                )
        elif "cloud" in vendor_template:
            profiles["cloud"] = self.builders["cloud"].build(
                vendor_template=vendor_template["cloud"], tier_level=tier_level
            )

        ai_data = vendor_template.get("ai_transparency", {})
        contains_ai = ai_data.get("contains_ai_ml") or ai_data.get("contains_ai/ml")
        if ai_data and contains_ai not in (False, "No", "no", "N/A", None):
            profiles["ai_transparency"] = self.builders["ai_transparency"].build(
                vendor_template=ai_data, tier_level=tier_level
            )

        # Compliance profile from CBOM + vendor template
        if hasattr(inventory, "profile_data") and inventory.profile_data:
            bom_compliance = inventory.profile_data.get("compliance", {})
            if bom_compliance:
                template_compliance = vendor_template.get("compliance", {})
                merged_compliance = {
                    **bom_compliance,
                    **template_compliance,
                }  # Template overrides BOM
                profiles["compliance"] = self.builders["compliance"].build(
                    vendor_template=merged_compliance, tier_level=tier_level
                )
            elif "compliance" in vendor_template:
                profiles["compliance"] = self.builders["compliance"].build(
                    vendor_template=vendor_template["compliance"], tier_level=tier_level
                )
        elif "compliance" in vendor_template:
            profiles["compliance"] = self.builders["compliance"].build(
                vendor_template=vendor_template["compliance"], tier_level=tier_level
            )

        # Build NetworkInfrastructure if present
        if vendor_template.get("network_infrastructure"):
            from techfacts.models.artifact import NetworkInfrastructure

            try:
                # Sanitize vendor template data (strip _comment, coerce types)
                net_infra_data = _sanitize_template_data(
                    vendor_template["network_infrastructure"], NetworkInfrastructure.model_fields
                )
                profiles["network_infrastructure"] = NetworkInfrastructure(**net_infra_data)
            except Exception as e:
                warnings.warn(
                    f"Could not build NetworkInfrastructure: {e}", UserWarning, stacklevel=2
                )

        # Remove None values
        profiles = {k: v for k, v in profiles.items() if v is not None}

        return self.container_class(**profiles)

    def _build_connectivity(
        self, inventory: Any, template: dict[str, Any] | None, tier_level: int
    ) -> BaseModel | None:
        """Build ConnectivityProfile from BOM-parsed network data + vendor declarations."""
        # Map discovered network data to v1.0 connectivity schema
        from techfacts.models.artifact import IngressRule, Protocol

        profile_data: dict[str, Any] = {}

        # Priority 1: BOM-parsed connectivity data (from SaaSBOM/SBOM)
        if hasattr(inventory, "profile_data") and inventory.profile_data:
            bom_connectivity = inventory.profile_data.get("connectivity", {})
            if bom_connectivity:
                profile_data.update(bom_connectivity)

        # Priority 2: Merge vendor template (overrides BOM if conflicts)
        if template:
            profile_data.update(template)

        # Fix: Add default version to wireless_capabilities if missing (schema requires it)
        if "wireless_capabilities" in profile_data:
            for wireless in profile_data["wireless_capabilities"]:
                if "version" not in wireless:
                    wireless["version"] = "N/A"

        # Add discovered ingress rules from listening ports
        if hasattr(inventory, "listening_ports") and inventory.listening_ports:
            if "ingress_rules" not in profile_data:
                ingress_rules = []
                for port_info in inventory.listening_ports[:20]:  # Limit to 20
                    try:
                        proto = (
                            Protocol.TCP if port_info.protocol.lower() == "tcp" else Protocol.UDP
                        )
                        rule = IngressRule(
                            port=port_info.port,
                            proto=proto,
                            purpose=port_info.service or f"Port {port_info.port}",
                        )
                        ingress_rules.append(rule)
                    except Exception:
                        continue

                if ingress_rules:
                    profile_data["discovered_ports"] = [
                        {
                            "port": p.port,
                            "protocol": p.protocol,
                            "service": p.service,
                            "state": p.state,
                        }
                        for p in inventory.listening_ports[:10]
                    ]

        return self.builders["connectivity"].build(
            vendor_template=profile_data, tier_level=tier_level
        )

    def _build_security(
        self, inventory: Any, template: dict[str, Any] | None, tier_level: int
    ) -> BaseModel | None:
        """Build SecurityProfile from BOM-parsed crypto/IAM data + vendor declarations."""
        profile_data: dict[str, Any] = {}

        # Priority 1: BOM-parsed security data (from CBOM)
        if hasattr(inventory, "profile_data") and inventory.profile_data:
            bom_security = inventory.profile_data.get("security", {})
            if bom_security:
                profile_data.update(bom_security)

        # Priority 2: Merge vendor template (overrides BOM if conflicts)
        if template:
            profile_data.update(template)
            if isinstance(profile_data.get("kernel_hardening_flags"), list):
                profile_data["kernel_hardening_flags"] = kernel_flags_from_rows(
                    profile_data["kernel_hardening_flags"]
                )

        # Add discovered hardening data
        if hasattr(inventory, "security_modules") and inventory.security_modules:
            valid_lsms = {"selinux", "apparmor", "seccomp", "landlock", "tomoyo", "smack"}
            lsm_list = [
                mod.lower() for mod in inventory.security_modules if mod.lower() in valid_lsms
            ]
            if lsm_list and "security_modules" not in profile_data:
                profile_data["security_modules"] = lsm_list

        if hasattr(inventory, "kernel_settings") and inventory.kernel_settings:
            if "kernel_hardening_flags" not in profile_data:
                profile_data["kernel_hardening_flags"] = {
                    name: str(setting.value) for name, setting in inventory.kernel_settings.items()
                }

        return self.builders["security"].build(vendor_template=profile_data, tier_level=tier_level)

    def _build_observability(
        self, inventory: Any, template: dict[str, Any] | None, tier_level: int
    ) -> BaseModel | None:
        """Build ObservabilityProfile from BOM-parsed operational data + vendor declarations."""
        profile_data: dict[str, Any] = {}

        # Priority 1: BOM-parsed observability data (from OBOM)
        if hasattr(inventory, "profile_data") and inventory.profile_data:
            bom_observability = inventory.profile_data.get("observability", {})
            if bom_observability:
                profile_data.update(bom_observability)

            # Add VEX-based vulnerability summary (from VEX document via BOM aggregator)
            vuln_summary = inventory.profile_data.get("vulnerability_summary")
            if vuln_summary:
                profile_data["vulnerability_summary"] = vuln_summary

        # Priority 2: Merge vendor template (overrides BOM if conflicts)
        if template:
            profile_data.update(template)

        # Add discovered logging data
        if hasattr(inventory, "logging") and inventory.logging:
            if "remote_syslog" not in profile_data and inventory.logging.remote_syslog:
                profile_data["remote_syslog"] = inventory.logging.remote_syslog
            if (
                "audit_logs_tamper_proof" not in profile_data
                and inventory.logging.audit_logs_tamper_proof is not None
            ):
                profile_data["audit_logs_tamper_proof"] = inventory.logging.audit_logs_tamper_proof

        # Note: Vulnerability summary is already included from BOM aggregator's profile_data
        # No need to re-process VEX statements here - aggregator handles both CSAF and CycloneDX VEX

        # Ecosystem mismatch detection: compare VEX vulnerability ecosystems against SBOM component ecosystems
        vuln_summary = profile_data.get("vulnerability_summary")
        if vuln_summary and isinstance(vuln_summary, dict):
            ecosystem_breakdown = vuln_summary.get("ecosystem_breakdown", {})
            if (
                ecosystem_breakdown
                and hasattr(inventory, "profile_data")
                and inventory.profile_data
            ):
                warnings = self._detect_ecosystem_mismatch(inventory, ecosystem_breakdown)
                if warnings:
                    vuln_summary["ecosystem_mismatch_warnings"] = warnings

        return self.builders["observability"].build(
            vendor_template=profile_data, tier_level=tier_level
        )

    def _detect_ecosystem_mismatch(
        self, inventory: Any, ecosystem_breakdown: dict[str, int]
    ) -> list[str]:
        """Detect when VEX vulnerability ecosystems don't match the primary SBOM ecosystems.

        Common scenario: Container image scanning (grype/trivy) discovers Go binaries
        (e.g., esbuild) bundled in a Node.js application's container image, generating
        Go stdlib CVEs that aren't relevant to the application code itself.

        Returns a list of human-readable warning strings.
        """
        warnings: list[str] = []

        # Count SBOM component ecosystems from PURLs
        sbom_ecosystems: dict[str, int] = {}
        total_sbom_components = 0
        if hasattr(inventory, "profile_data") and inventory.profile_data:
            lifecycle = inventory.profile_data.get("lifecycle", {})
            installed_packages = lifecycle.get("installed_packages", [])
            for pkg in installed_packages:
                purl = pkg.get("purl", "")
                if purl and purl.startswith("pkg:"):
                    try:
                        eco = purl[4:].split("/")[0].split("?")[0].lower()
                        sbom_ecosystems[eco] = sbom_ecosystems.get(eco, 0) + 1
                        total_sbom_components += 1
                    except (IndexError, ValueError):
                        pass

        if not sbom_ecosystems or total_sbom_components == 0:
            return warnings

        # Determine primary ecosystem (majority of SBOM components)
        primary_ecosystem = max(sbom_ecosystems, key=lambda eco: sbom_ecosystems[eco])
        primary_pct = (sbom_ecosystems[primary_ecosystem] / total_sbom_components) * 100

        total_vulns = sum(ecosystem_breakdown.values())
        if total_vulns == 0:
            return warnings

        # Check each VEX ecosystem against SBOM composition
        for vuln_eco, vuln_count in sorted(ecosystem_breakdown.items(), key=lambda x: -x[1]):
            vuln_pct = (vuln_count / total_vulns) * 100
            sbom_count = sbom_ecosystems.get(vuln_eco, 0)
            sbom_pct = (sbom_count / total_sbom_components) * 100

            # Mismatch: ecosystem has significant vulns but minimal SBOM presence
            if vuln_pct > 20 and sbom_pct < 10 and vuln_eco != primary_ecosystem:
                if sbom_count == 0:
                    warnings.append(
                        f"{vuln_count} vulnerabilities ({vuln_pct:.0f}%) target '{vuln_eco}' packages, "
                        f"but no '{vuln_eco}' components found in SBOM. "
                        f"These likely originate from container image system dependencies."
                    )
                else:
                    warnings.append(
                        f"{vuln_count} vulnerabilities ({vuln_pct:.0f}%) target '{vuln_eco}' packages, "
                        f"but SBOM is predominantly '{primary_ecosystem}' ({primary_pct:.0f}%). "
                        f"Only {sbom_count} '{vuln_eco}' component(s) ({sbom_pct:.0f}%) in SBOM — "
                        f"these CVEs likely originate from bundled build tools or container image dependencies."
                    )

        return warnings

    def _generate_vex_summary(
        self, vex_statements: list[dict[str, Any]] | None
    ) -> VulnerabilitySummary | None:
        """Generate vulnerability summary from VEX statements for procurement teams.

        P0-2: Extract CVSS vector strings for exploitability context
        P1-4: Extract CWE classifications for attack pattern mapping
        """
        if not vex_statements:
            return None

        from techfacts.models.artifact import VulnerabilityDetail, VulnerabilitySummary

        summary_data: dict[str, Any] = {
            "total_vulnerabilities": len(vex_statements),
            "affected": 0,
            "not_affected": 0,
            "under_investigation": 0,
            "fixed": 0,
            "critical_count": 0,
            "high_count": 0,
            "medium_count": 0,
            "low_count": 0,
            "sample_cves": [],
            "detailed_vulnerabilities": [],
        }

        for vuln in vex_statements:
            # Extract CVE ID
            vuln_id = vuln.get("id", "UNKNOWN")
            if len(summary_data["sample_cves"]) < 10:  # Limit to 10 samples
                summary_data["sample_cves"].append(vuln_id)

            # Extract analysis state (CycloneDX VEX format)
            analysis = vuln.get("analysis", {})
            state = analysis.get("state", "unknown")
            if state == "not_affected":
                summary_data["not_affected"] += 1
            elif state == "affected":
                summary_data["affected"] += 1
            elif state == "in_triage" or state == "under_investigation":
                summary_data["under_investigation"] += 1
            elif state == "resolved" or state == "resolved_with_pedigree":
                summary_data["fixed"] += 1

            # Extract severity and CVSS from ratings (P0-2)
            ratings = vuln.get("ratings", [])
            severity = "unknown"
            cvss_score = None
            cvss_vector = None

            if ratings:
                # Use first rating (typically NVD)
                first_rating = ratings[0]
                severity = first_rating.get("severity", "unknown").lower()
                cvss_score = first_rating.get("score")
                cvss_vector = first_rating.get("vector")  # P0-2: Extract CVSS vector string

                if severity == "critical":
                    summary_data["critical_count"] += 1
                elif severity == "high":
                    summary_data["high_count"] += 1
                elif severity == "medium":
                    summary_data["medium_count"] += 1
                elif severity == "low":
                    summary_data["low_count"] += 1

            # P1-4: Extract CWE classifications
            cwes = vuln.get("cwes")

            # Extract vendor analysis details
            justification = analysis.get("justification")
            responses = analysis.get("response", [])
            _detail = analysis.get("detail")

            # Extract advisory URLs
            advisories = vuln.get("advisories", [])
            advisory_urls = [adv.get("url") for adv in advisories if adv.get("url")]

            # Extract detection tool
            tools = vuln.get("tools", [])
            detection_tool = None
            if tools:
                tool = tools[0]
                vendor = tool.get("vendor", "")
                name = tool.get("name", "")
                version = tool.get("version", "")
                detection_tool = f"{vendor} {name} {version}".strip() if vendor or name else None

            # Extract affected components and ecosystems from VEX affects
            affects = vuln.get("affects", [])
            affected_components = []
            affected_ecosystems = set()
            for affect in affects:
                ref = affect.get("ref", "")
                if ref:
                    affected_components.append(ref)
                    # Extract ecosystem from PURL: "pkg:<ecosystem>/..."
                    if ref.startswith("pkg:"):
                        try:
                            eco = ref[4:].split("/")[0].split("?")[0].lower()
                            if eco:
                                affected_ecosystems.add(eco)
                        except (IndexError, ValueError):
                            pass

            # Create detailed vulnerability entry
            vuln_detail = VulnerabilityDetail(
                cve_id=vuln_id,
                cwes=cwes,  # P1-4
                severity=severity,
                cvss_score=cvss_score,
                cvss_vector=cvss_vector,  # P0-2
                analysis_state=state,
                analysis_justification=justification,
                vendor_response=responses if responses else None,
                advisory_urls=advisory_urls if advisory_urls else None,
                detection_tool=detection_tool,
                affected_components=affected_components[:20] if affected_components else None,
                affected_ecosystems=sorted(affected_ecosystems) if affected_ecosystems else None,
            )

            summary_data["detailed_vulnerabilities"].append(vuln_detail)

        # Build ecosystem breakdown from detailed vulnerabilities
        ecosystem_counts: dict[str, int] = {}
        for dv in summary_data["detailed_vulnerabilities"]:
            for eco in dv.affected_ecosystems or []:
                ecosystem_counts[eco] = ecosystem_counts.get(eco, 0) + 1
        if ecosystem_counts:
            summary_data["ecosystem_breakdown"] = ecosystem_counts

        # Limit detailed vulnerabilities to top 20 by severity
        if len(summary_data["detailed_vulnerabilities"]) > 20:
            # Sort by severity (critical > high > medium > low)
            severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "unknown": 4}
            summary_data["detailed_vulnerabilities"].sort(
                key=lambda v: severity_order.get(v.severity, 4)
            )
            summary_data["detailed_vulnerabilities"] = summary_data["detailed_vulnerabilities"][:20]

        return VulnerabilitySummary(**summary_data)

    def _build_lifecycle(
        self, inventory: Any, template: dict[str, Any] | None, tier_level: int
    ) -> BaseModel | None:
        """Build LifecycleProfile from BOM-parsed software/manufacturing data + vendor declarations.

        BOM aggregator extracts packages, licenses, supply chain from SBOM+MBOM.
        Vendor template can override or supplement with additional lifecycle metadata.
        """
        profile_data: dict[str, Any] = {}

        # Priority 1: BOM-parsed lifecycle data (from SBOM + MBOM)
        if hasattr(inventory, "profile_data") and inventory.profile_data:
            bom_lifecycle = inventory.profile_data.get("lifecycle", {})
            if bom_lifecycle:
                profile_data.update(bom_lifecycle)

        # Priority 2: Merge vendor template (overrides BOM if conflicts)
        if template:
            profile_data.update(template)

        # Name the SBOM the inventory came from when the template names none. The
        # file name only: the path as given names a directory on the vendor's machine.
        sbom_ref = getattr(inventory, "sbom_ref", None)
        references = profile_data.get("bom_references")
        if sbom_ref and (references is None or isinstance(references, dict)):
            if not (references or {}).get("sbom"):
                sbom = {"path": re.split(r"[\\/]", str(sbom_ref))[-1]}
                if getattr(inventory, "sbom_format", None):
                    sbom["format"] = inventory.sbom_format
                profile_data["bom_references"] = {**(references or {}), "sbom": sbom}

        # Optionally add lightweight SBOM summary metadata (if generated with --sbom-summary)
        # This is NOT the full SBOM, just high-level stats for quick assessment
        if hasattr(inventory, "sbom_summary") and inventory.sbom_summary:
            if "sbom_data" not in profile_data:
                profile_data["sbom_data"] = inventory.sbom_summary

        return self.builders["lifecycle"].build(vendor_template=profile_data, tier_level=tier_level)


# The profiles the declaration and SL checkers read
CHECKED_PROFILES = (
    "security",
    "compliance",
    "lifecycle",
    "observability",
    "cloud",
    "connectivity",
    "physical",
)


def stored_profiles(inventory: Any, vendor_template: dict[str, Any]) -> dict[str, Any]:
    """Return the checked profiles as the artifact stores them, as JSON-ready dicts.

    Builds them as ArtifactBuilder does, from the template's profiles and
    the BOM data, so a checker credits only what the artifact keeps. Text
    where the schema wants a list ("password" for authentication_methods)
    leaves the security profile out of the artifact, and a checker then
    finds no declaration. Model defaults are left out: a field counts only
    when the template or a BOM sets it.

    Each profile builds from its own template section, so the other
    sections stay out. The builders work on a copy, as the artifact build
    reads the template afterwards. tf-generate warns about a profile it
    cannot build when it builds the artifact, so this build stays quiet.
    """
    profiles = template_profiles(vendor_template)
    checked = {name: copy.deepcopy(profiles[name]) for name in CHECKED_PROFILES if name in profiles}
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")
        built = SecurityProfilesFactory().build_from_inventory(
            inventory=inventory, vendor_template=checked
        )
    return built.model_dump(mode="json", exclude_unset=True, exclude_none=True)
