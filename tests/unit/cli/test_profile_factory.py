# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Unit tests for profile_factory type coercion and sanitization."""

import copy
import math
import types as types_module
import warnings
from typing import Literal, Optional

import pytest
from pydantic import AliasChoices, BaseModel, ConfigDict, Field, HttpUrl, model_validator

from techfacts.cli.profile_factory import (
    ProfileBuilder,
    SecurityProfilesFactory,
    _coerce_literal,
    _resolve_annotation,
    _sanitize_template_data,
)
from techfacts.validation.file_loaders import SystemInventory


def test_coerce_literal_exact_match():
    assert _coerce_literal("tls_server", ("tls_server", "tls_client")) == "tls_server"


def test_coerce_literal_case_normalize():
    assert (
        _coerce_literal("TLS Server", ("tls_server", "tls_client", "code_signing")) == "tls_server"
    )


def test_coerce_literal_spaces_to_underscores():
    assert _coerce_literal("In Transit", ("at_rest", "in_transit", "backup")) == "in_transit"
    assert _coerce_literal("At Rest", ("at_rest", "in_transit", "backup")) == "at_rest"


def test_coerce_literal_parenthetical_strip():
    assert _coerce_literal("CLI (SSH)", ("web_ui", "cli_ssh", "snmp", "rest_api")) == "cli_ssh"


def test_coerce_literal_case_insensitive():
    assert _coerce_literal("BACKUP", ("at_rest", "in_transit", "backup")) == "backup"


def test_coerce_literal_no_match_passthrough():
    # Unknown value passes through for Pydantic to handle
    assert _coerce_literal("Something Unknown", ("tls_server",)) == "Something Unknown"


def test_coerce_literal_substring_match():
    assert _coerce_literal("REST API", ("web_ui", "cli_ssh", "snmp", "rest_api")) == "rest_api"


def test_coerce_literal_reads_no_value_out_of_a_negation():
    """The value a negation names is the one the vendor rules out."""
    mechanisms = ("none", "manual", "automatic", "federated")
    assert _coerce_literal("No automatic updates", mechanisms) == "No automatic updates"


def test_coerce_literal_claim_must_lead_the_answer():
    levels = ("self_attested", "certified", "none")
    assert _coerce_literal("Certified by TUV SUD", levels, claim=True) == "certified"
    assert _coerce_literal("Self-certified", levels, claim=True) == "Self-certified"
    assert _coerce_literal("Uncertified", levels, claim=True) == "Uncertified"
    assert _coerce_literal("Certified (expired)", levels, claim=True) == "Certified (expired)"


_STANDARDS = ("iec_62443", "nist_800_53", "pci_dss", "iso_27001")


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ("IEC 62443-4-1", "iec_62443"),
        ("IEC 62443-4-2 SL2", "iec_62443"),
        ("PCI DSS v4.0", "pci_dss"),
        ("NIST 800-53 Rev. 5", "nist_800_53"),
    ],
)
def test_coerce_literal_claim_matches_the_normalized_name(answer, expected):
    assert _coerce_literal(answer, _STANDARDS, claim=True) == expected


def test_coerce_literal_claim_named_later_in_the_answer_is_not_read():
    answer = "Compliant with IEC 62443"
    assert _coerce_literal(answer, _STANDARDS, claim=True) == answer


def test_coerce_literal_matches_the_normalized_value_outside_claims():
    interfaces = ("web_ui", "cli_ssh", "snmp", "rest_api")
    assert _coerce_literal("REST API over HTTPS", interfaces) == "rest_api"


# --------------------------------------------------------------------------
# _resolve_annotation: Python 3.10+ X | None (types.UnionType) support
# --------------------------------------------------------------------------


class _NestedModel(BaseModel):
    x: int = 0


def test_resolve_annotation_unwraps_new_style_union_none():
    """_resolve_annotation must unwrap X | None (types.UnionType, Python 3.10+)."""
    annotation = _NestedModel | None  # produces types.UnionType in Python 3.10+
    assert isinstance(annotation, types_module.UnionType)
    result = _resolve_annotation(annotation)
    assert result is _NestedModel


def test_resolve_annotation_still_handles_optional():
    """_resolve_annotation continues to handle Optional[X] (typing.Union[X, None])."""
    result = _resolve_annotation(Optional[_NestedModel])  # noqa: UP045
    assert result is _NestedModel


def test_resolve_annotation_plain_type_passthrough():
    """_resolve_annotation returns plain types unchanged."""
    assert _resolve_annotation(int) is int
    assert _resolve_annotation(str) is str


# --------------------------------------------------------------------------
# _sanitize_template_data: list[Literal[...]] item coercion
# --------------------------------------------------------------------------


class _ComplianceLike(BaseModel):
    security_standards_compliance: list[Literal["iec_62443", "nist_800_53", "nist_csf"]] = []


def test_sanitize_list_of_literal_coerces_human_readable_items():
    """Human-readable list items must be coerced to matching Literal values."""
    data = {"security_standards_compliance": ["IEC 62443", "NIST 800-53"]}
    result = _sanitize_template_data(data, _ComplianceLike.model_fields)
    assert result["security_standards_compliance"] == ["iec_62443", "nist_800_53"]


def test_sanitize_list_of_literal_passthrough_already_valid():
    """Valid Literal values must pass through unchanged."""
    data = {"security_standards_compliance": ["iec_62443", "nist_csf"]}
    result = _sanitize_template_data(data, _ComplianceLike.model_fields)
    assert result["security_standards_compliance"] == ["iec_62443", "nist_csf"]


class _AssuranceLike(BaseModel):
    assurance_level: Literal[
        "vendor_self_assessed",
        "vendor_declared",
        "self_attested",
        "third_party_audited",
        "certified",
        "none",
    ] = "vendor_self_assessed"


def test_sanitize_scalar_literal_falls_back_to_default_when_unresolvable():
    """A claims-only profile maps an unknown Literal value to the field default."""
    data = {"assurance_level": "BASIC"}  # Legacy EU CRA tier label, not in schema
    result = _sanitize_template_data(data, _AssuranceLike.model_fields, strict=True)
    assert result["assurance_level"] == "vendor_self_assessed"


class _CertificatePolicyLike(BaseModel):
    validation_mode: Literal["full_chain", "pinned_ca", "ca_trusted", "none"] = "full_chain"


def test_unknown_literal_outside_claims_keeps_the_answer():
    """The default can claim more than the vendor said: "disabled" is not "full_chain"."""
    data = {"validation_mode": "disabled"}
    result = _sanitize_template_data(data, _CertificatePolicyLike.model_fields)
    assert result["validation_mode"] == "disabled"


class _DefaultedFlags(BaseModel):
    mfa_supported: bool = False
    has_tamper_detection: bool = False
    requires_authentication: bool = True


@pytest.mark.parametrize(
    ("answer", "expected"),
    [
        ("true - configurable", True),
        ("Yes, via RADIUS", True),
        ("N/A (software product)", False),
        ("false - planned for v3", False),
        ("No", False),
    ],
)
def test_defaulted_bool_reads_a_clear_answer(answer, expected):
    result = _sanitize_template_data({"has_tamper_detection": answer}, _DefaultedFlags.model_fields)
    assert result["has_tamper_detection"] is expected


@pytest.mark.parametrize("answer", ["Planned", "Pending", "Depends on configuration", 2])
def test_defaulted_bool_keeps_unclear_text_for_pydantic_to_reject(answer):
    """Unclear text used to read as True: "Planned" claimed MFA support."""
    result = _sanitize_template_data({"mfa_supported": answer}, _DefaultedFlags.model_fields)
    assert result["mfa_supported"] == answer


@pytest.mark.parametrize("answer", ["", "  ", "TODO: confirm", None])
def test_defaulted_bool_unfilled_answer_leaves_the_default(answer):
    result = _sanitize_template_data(
        {"requires_authentication": answer}, _DefaultedFlags.model_fields
    )
    assert "requires_authentication" not in result


def test_unclear_bool_never_becomes_a_claim():
    """An exposure profile stays all-or-nothing: the builder rejects it with a warning."""
    with pytest.warns(UserWarning, match="Could not build _DefaultedFlags"):
        profile = ProfileBuilder(_DefaultedFlags).build(
            vendor_template={"mfa_supported": "Planned"}
        )
    assert profile is None


def test_sanitize_scalar_literal_coerces_normalizable_values():
    """Normalizable values (spacing/case differences) are coerced to their Literal."""
    data = {"assurance_level": "Vendor Self Assessed"}
    result = _sanitize_template_data(data, _AssuranceLike.model_fields)
    assert result["assurance_level"] == "vendor_self_assessed"


# --------------------------------------------------------------------------
# ProfileBuilder: warning on build failure
# --------------------------------------------------------------------------


class _StrictProfile(BaseModel):
    """A profile that rejects extra fields, causing build() to fail."""

    model_config = {"extra": "forbid"}
    value: str = "ok"


def test_profile_builder_emits_warning_on_failure():
    """ProfileBuilder.build() must emit a UserWarning when profile construction fails."""
    builder = ProfileBuilder(_StrictProfile)
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        # "forbidden_extra" is not in schema — extra='forbid' causes Pydantic to raise
        result = builder.build(vendor_template={"forbidden_extra": "bad"})
    assert result is None
    assert any("_StrictProfile" in str(w.message) for w in caught)


# --------------------------------------------------------------------------
# Optional URL fields: an invalid value empties the field, not the profile
# --------------------------------------------------------------------------


def _run(builder, template):
    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        profile = builder.build(vendor_template=template)
    return profile, [str(w.message) for w in caught]


def _build(model, template, **options):
    return _run(ProfileBuilder(model, **options), template)


def _build_profile(name, template):
    """Build with the builder tf-generate uses for profile ``name``."""
    return _run(SecurityProfilesFactory().builders[name], template)


def _build_compliance(**fields):
    return _build_profile("compliance", fields)


def test_invalid_policy_url_keeps_the_rest_of_the_compliance_profile():
    """md_parser turns "TODO: URL to your policy" into "URL to your policy"."""
    profile, messages = _build_compliance(
        security_contact="psirt@acme.example.com",
        vulnerability_disclosure_policy_url="URL to your policy",
        incident_notification_hours=72,
    )
    assert profile is not None
    assert profile.security_contact == "psirt@acme.example.com"
    assert profile.vulnerability_disclosure_policy_url is None
    assert profile.incident_notification_hours == 72
    assert any(
        "vulnerability_disclosure_policy_url" in m and "not a valid URL" in m for m in messages
    )
    assert not any("Could not build" in m for m in messages)


@pytest.mark.parametrize("unfilled", ["  ", "TODO: URL to your vulnerability disclosure policy"])
def test_unfilled_policy_url_is_empty_without_a_warning(unfilled):
    profile, messages = _build_compliance(
        security_contact="psirt@acme.example.com", vulnerability_disclosure_policy_url=unfilled
    )
    assert profile is not None
    assert profile.vulnerability_disclosure_policy_url is None
    assert messages == []


def test_valid_policy_url_is_kept():
    profile, messages = _build_compliance(
        vulnerability_disclosure_policy_url="https://acme.example.com/.well-known/security.txt"
    )
    assert str(profile.vulnerability_disclosure_policy_url) == (
        "https://acme.example.com/.well-known/security.txt"
    )
    assert messages == []


class _RequiredUrl(BaseModel):
    url: HttpUrl


def test_required_url_field_is_left_for_pydantic_to_reject():
    """Only optional URL fields are emptied; a required one still fails loudly."""
    result = _sanitize_template_data({"url": "not a url"}, _RequiredUrl.model_fields)
    assert result == {"url": "not a url"}


# --------------------------------------------------------------------------
# In a claims-only profile (compliance), a rejected value costs that value,
# not the whole profile. Every other profile stays all-or-nothing.
# --------------------------------------------------------------------------


def _dropped(messages):
    return [m for m in messages if "dropped" in m]


def test_only_the_compliance_builder_is_claims_only():
    builders = SecurityProfilesFactory().builders
    assert [name for name, builder in builders.items() if builder.claims_only] == ["compliance"]


def test_rejected_values_keep_the_rest_of_the_compliance_profile():
    profile, messages = _build_compliance(
        security_contact="psirt@acme.example.com",
        vulnerability_disclosure_policy_url="https://acme.example.com/security.txt",
        security_standards_compliance=["ISASecure CSA", "iso_27001"],
        regulatory_certifications={"fcc": "Part 15"},
    )
    assert profile is not None
    assert profile.security_contact == "psirt@acme.example.com"
    assert str(profile.vulnerability_disclosure_policy_url) == (
        "https://acme.example.com/security.txt"
    )
    assert profile.security_standards_compliance == ["iso_27001"]
    assert profile.regulatory_certifications == []
    dropped = _dropped(messages)
    assert len(dropped) == 2, messages
    assert any("security_standards_compliance" in m and "'ISASecure CSA'" in m for m in dropped)
    assert any("regulatory_certifications" in m and "'fcc'" in m for m in dropped)
    assert not any("Could not build" in m for m in messages)


def test_compliance_text_list_reads_like_the_markdown_list():
    """md_parser splits "FCC Part 15, CE" on commas; JSON text gets the same reading."""
    profile, messages = _build_compliance(regulatory_certifications="FCC Part 15, CE")
    assert messages == []
    assert profile.regulatory_certifications == ["FCC Part 15", "CE"]


def test_one_warning_per_field_names_each_rejected_item():
    profile, messages = _build_compliance(
        security_standards_compliance=["ISASecure CSA", "iso_27001", "ACME Internal"],
    )
    assert profile.security_standards_compliance == ["iso_27001"]
    dropped = _dropped(messages)
    assert len(dropped) == 1, messages
    assert "'ISASecure CSA'" in dropped[0]
    assert "'ACME Internal'" in dropped[0]


@pytest.mark.parametrize(
    "answer",
    [
        "Not certified",
        "Uncertified",
        "Self-certified",
        "Certified (expired)",
        "Third-party audited (pending)",
    ],
)
def test_qualified_assurance_level_is_not_the_claim(answer):
    """The level falls back to the default with a warning, not to a stronger claim."""
    profile, messages = _build_compliance(assurance_level=answer)
    assert profile.assurance_level == "vendor_self_assessed"
    assert any(repr(answer) in m and "Using field default" in m for m in messages), messages


def test_assurance_level_that_leads_the_answer_is_the_claim():
    profile, messages = _build_compliance(assurance_level="Certified by TUV SUD")
    assert messages == []
    assert profile.assurance_level == "certified"


@pytest.mark.parametrize(
    "answer", ["IEC 62443 (pending)", "Not HIPAA compliant", "GDPR (planned)", "SOC2 - not yet"]
)
def test_negated_standard_is_dropped_not_claimed(answer):
    profile, messages = _build_compliance(security_standards_compliance=[answer, "iso_27001"])
    assert profile.security_standards_compliance == ["iso_27001"]
    assert any(repr(answer) in m for m in _dropped(messages)), messages


def test_negated_answer_outside_compliance_is_not_read_as_the_value():
    """An answer of "No automatic updates" is not "automatic": the profile is not built."""
    profile, messages = _build_profile(
        "ai_transparency",
        {"model_update_mechanism": "No automatic updates", "training_data_source": "synthetic"},
    )
    assert profile is None
    assert any("Could not build AITransparencyProfile" in m for m in messages), messages


def test_standard_with_part_or_version_is_claimed():
    """IEC 62443-4-1 is a part of IEC 62443; PCI DSS v4.0 is a version of PCI DSS."""
    profile, messages = _build_compliance(
        security_standards_compliance=["IEC 62443-4-1", "PCI DSS v4.0"]
    )
    assert messages == []
    assert profile.security_standards_compliance == ["iec_62443", "pci_dss"]


def test_negated_fips_level_is_not_claimed():
    """The normalized text holds fips_140_2_level_1; the negation keeps it out."""
    profile, messages = _build_profile(
        "security", {"fips_140_compliance": "Not FIPS 140-2 Level 1 validated"}
    )
    assert profile is None
    assert any("Could not build SecurityProfile" in m for m in messages), messages


class _Rule(BaseModel):
    port: int


class _Rules(BaseModel):
    rules: list[_Rule] = []
    name: str | None = None


_RULES = {"rules": [{"port": 443}, {"port": "any"}, {"port": 22}], "name": "gw"}


def test_rejected_item_of_a_model_list_is_dropped_alone():
    profile, messages = _build(_Rules, _RULES, claims_only=True)
    assert profile is not None
    assert [rule.port for rule in profile.rules] == [443, 22]
    assert profile.name == "gw"
    dropped = _dropped(messages)
    assert len(dropped) == 1, messages
    assert "rules" in dropped[0]
    assert "port" in dropped[0]


def test_rejected_item_fails_a_profile_that_is_not_claims_only():
    profile, messages = _build(_Rules, _RULES)
    assert profile is None
    assert any("Could not build _Rules" in m for m in messages)
    assert _dropped(messages) == []


def test_exposure_profile_with_a_bad_rule_is_not_built():
    """Dropping the port 23 rule would leave an artifact that understates exposure."""
    https = {
        "direction": "inbound",
        "port_range": "443",
        "protocol": "TCP",
        "purpose": "HTTPS management",
    }
    telnet = {
        "direction": "inbound",
        "port_range": "23",
        "protocol": "TCP",
        "purpose": "Telnet console",
        "max_connections": "unlimited",  # Not a number
    }
    profile, messages = _build_profile("connectivity", {"network_requirements": [https, telnet]})
    assert profile is None
    assert any("Could not build ConnectivityProfile" in m for m in messages)


def test_exposure_profile_keeps_a_rule_with_no_purpose():
    """The port 23 rule stays with its purpose blank: the artifact shows all the exposure."""
    https = {
        "direction": "inbound",
        "port_range": "443",
        "protocol": "TCP",
        "purpose": "HTTPS management",
    }
    telnet = {"direction": "inbound", "port_range": "23", "protocol": "TCP"}  # No purpose
    profile, _ = _build_profile("connectivity", {"network_requirements": [https, telnet]})
    assert [(r.port_range, r.purpose) for r in profile.network_requirements] == [
        ("443", "HTTPS management"),
        ("23", ""),
    ]


class _RequiredCount(BaseModel):
    count: int
    note: str | None = None


def test_rejected_required_field_still_fails_the_profile():
    profile, messages = _build(_RequiredCount, {"count": "many", "note": "x"}, claims_only=True)
    assert profile is None
    assert any("Could not build _RequiredCount" in m for m in messages)
    assert _dropped(messages) == []


class _Ordered(BaseModel):
    low: int = 0
    high: int = 0

    @model_validator(mode="after")
    def _low_first(self):
        if self.low > self.high:
            raise ValueError("low must not exceed high")
        return self


def test_model_level_error_still_fails_the_profile():
    profile, messages = _build(_Ordered, {"low": 5, "high": 1}, claims_only=True)
    assert profile is None
    assert any("Could not build _Ordered" in m for m in messages)


class _Paired(BaseModel):
    low: int | None = None
    high: int | None = None

    @model_validator(mode="after")
    def _both_or_neither(self):
        if (self.low is None) != (self.high is None):
            raise ValueError("set low and high together")
        return self


def test_profile_fails_when_the_remaining_values_do_not_validate():
    """Dropping 'high' leaves 'low' alone, which the model rejects."""
    profile, messages = _build(_Paired, {"low": 1, "high": "lots"}, claims_only=True)
    assert profile is None
    assert any("Could not build _Paired" in m for m in messages)
    assert _dropped(messages) == [], "no value was dropped from a profile that was not built"


# --------------------------------------------------------------------------
# A claims-only profile takes only clear answers
# --------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("answer", "expected"),
    [("Yes", True), ("true - per ISO/IEC 29147:2018", True), ("No", False), ("N/A", False)],
)
def test_clear_yes_or_no_is_read(answer, expected):
    profile, messages = _build_compliance(iso_29147_compliant=answer)
    assert profile.iso_29147_compliant is expected
    assert _dropped(messages) == []


@pytest.mark.parametrize("answer", ["Planned", "In progress", "Pending"])
def test_unclear_yes_or_no_is_dropped(answer):
    """Read loosely, "Planned" would become a claim of ISO 29147 compliance."""
    profile, messages = _build_compliance(
        security_contact="psirt@acme.example.com", iso_29147_compliant=answer
    )
    assert profile.security_contact == "psirt@acme.example.com"
    assert profile.iso_29147_compliant is None
    dropped = _dropped(messages)
    assert len(dropped) == 1, messages
    assert "iso_29147_compliant" in dropped[0]
    assert repr(answer) in dropped[0]


@pytest.mark.parametrize(
    "value",
    [
        True,
        "Yes",
        "Pending",
        -1,
        "within 30 days",
        "24-48 hours",
        0.5,
        "0.5",
        "1,000",
        "1e3",
        float("nan"),
        float("inf"),
    ],
)
def test_number_field_drops_a_value_that_is_not_a_number(value):
    """A "Yes" next to "Coordinated Disclosure Window (days)" is not a 1-day window."""
    profile, messages = _build_compliance(
        security_contact="psirt@acme.example.com", coordinated_disclosure_window_days=value
    )
    assert profile.security_contact == "psirt@acme.example.com"
    assert profile.coordinated_disclosure_window_days is None
    dropped = _dropped(messages)
    assert len(dropped) == 1, messages
    assert "coordinated_disclosure_window_days" in dropped[0]


@pytest.mark.parametrize(
    ("value", "expected"),
    [(90, 90), (90.0, 90), ("90", 90), ("90 days", 90), ("72h", 72), ("48 - within two days", 48)],
)
def test_number_field_reads_a_number(value, expected):
    profile, messages = _build_compliance(coordinated_disclosure_window_days=value)
    assert profile.coordinated_disclosure_window_days == expected
    assert messages == []


# --------------------------------------------------------------------------
# "N/A" in an optional number field means no value, not 0
# --------------------------------------------------------------------------


class _Hours(BaseModel):
    new_style: int | None = None
    old_style: Optional[int] = None  # noqa: UP045
    plain: int = 5


@pytest.mark.parametrize("answer", ["N/A", "none", ""])
def test_not_applicable_empties_an_optional_number(answer):
    data = {"new_style": answer, "old_style": answer, "plain": answer}
    result = _sanitize_template_data(data, _Hours.model_fields)
    assert result == {"new_style": None, "old_style": None, "plain": 0}


def test_not_applicable_patch_sla_is_not_a_zero_hour_claim():
    profile, messages = _build_compliance(patch_sla_critical_hours="N/A")
    assert profile.patch_sla_critical_hours is None
    assert messages == []


def test_lenient_number_reading_outside_claims_only_profiles():
    """Ports and other exposure numbers keep the first number ("443 - configurable")."""

    class _Port(BaseModel):
        port: int | None = None

    result = _sanitize_template_data({"port": "443 - could be any port"}, _Port.model_fields)
    assert result == {"port": 443}
    port = _sanitize_template_data({"port": float("nan")}, _Port.model_fields)["port"]
    assert math.isnan(port), "NaN stays for Pydantic to reject; int(NaN) used to raise"


# --------------------------------------------------------------------------
# Template names, optional yes/no answers and text lists
# --------------------------------------------------------------------------


class _Aliased(BaseModel):
    model_config = ConfigDict(populate_by_name=True)

    exists: bool | None = Field(None, validation_alias=AliasChoices("exists", "present"))
    count: int | None = Field(None, alias="itemCount")


def test_a_key_given_by_alias_is_coerced_like_the_field_name():
    result = _sanitize_template_data(
        {"present": "No - first boot wizard", "itemCount": "3 items"}, _Aliased.model_fields
    )
    assert result == {"present": False, "itemCount": 3}


def test_security_answers_reach_the_security_profile():
    """The template names these answers; the artifact used to drop all five."""
    profile, messages = _build_profile(
        "security",
        {
            "authentication_required": True,
            "default_credentials_present": "Yes - printed on the label",
            "session_timeout_minutes": "15 minutes",
            "tls_enforced": "Yes",
            "tls_versions": ["TLSv1.2", "TLSv1.3"],
        },
    )
    assert messages == []
    assert profile.model_dump(
        include={
            "authentication_required",
            "default_credentials_exist",
            "session_timeout_minutes",
            "tls_enforced",
            "tls_versions",
        }
    ) == {
        "authentication_required": True,
        "default_credentials_exist": True,
        "session_timeout_minutes": 15,
        "tls_enforced": True,
        "tls_versions": ["TLSv1.2", "TLSv1.3"],
    }


def test_the_artifact_names_default_credentials_once():
    profile, _ = _build_profile("security", {"default_credentials_present": False})
    document = profile.model_dump(mode="json", by_alias=True, exclude_none=True)
    assert document["default_credentials_exist"] is False
    assert "default_credentials_present" not in document


def test_rollback_answer_reaches_the_lifecycle_profile():
    profile, messages = _build_profile("lifecycle", {"rollback_supported": "Yes"})
    assert messages == []
    assert profile.rollback_supported is True


@pytest.mark.parametrize(
    ("answer", "expected"), [("Yes", True), ("no - plaintext Modbus on port 502", False)]
)
def test_an_optional_yes_or_no_reads_a_clear_answer(answer, expected):
    profile, messages = _build_profile(
        "security", {"tls_enforced": answer, "default_credentials_present": answer}
    )
    assert messages == []
    assert profile.tls_enforced is expected
    assert profile.default_credentials_exist is expected


@pytest.mark.parametrize("answer", ["Pending", "Planned"])
def test_an_optional_yes_or_no_reads_an_unclear_answer_as_not_declared(answer):
    """Read loosely, "Pending" would become a claim that TLS is enforced."""
    profile, messages = _build_profile(
        "security", {"tls_enforced": answer, "default_credentials_present": answer}
    )
    assert profile.tls_enforced is None
    assert profile.default_credentials_exist is None
    assert len(messages) == 2, messages
    assert all(repr(answer) in m and "not a yes or no answer" in m for m in messages)
    assert any("'tls_enforced'" in m for m in messages)
    assert any("'default_credentials_present'" in m for m in messages)


def test_text_in_a_list_of_text_field_is_split():
    """The text used to fail list[str] and drop the whole security profile."""
    profile, messages = _build_profile(
        "security", {"tls_versions": "TLSv1.2, TLSv1.3", "mfa_supported": True}
    )
    assert messages == []
    assert profile.tls_versions == ["TLSv1.2", "TLSv1.3"]
    assert profile.mfa_supported is True


# One field per profile, as the BOM aggregator would fill it in
_BOM_PROFILES = {
    "connectivity": {"network_required": True},
    "security": {"mfa_supported": True},
    "physical": {"has_tamper_detection": True},
    "observability": {"supports_remote_logging": True},
    "lifecycle": {"update_frequency": "quarterly"},
    "cloud": {"requires_cloud_connectivity": False},
    "compliance": {"security_contact": "psirt@acme.example.com"},
}


@pytest.mark.parametrize("value", [None, "n/a", ["see the HBOM"]], ids=["null", "text", "list"])
def test_profile_section_that_is_not_an_object_is_left_out(value):
    """The section used to crash the BOM merge (TypeError) or the builder (ValueError)."""
    sections = (*_BOM_PROFILES, "ai_transparency", "network_infrastructure")
    inventory = SystemInventory(profile_data=copy.deepcopy(_BOM_PROFILES))

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        profiles = SecurityProfilesFactory().build_from_inventory(
            inventory, vendor_template=dict.fromkeys(sections, value), tier_level=3
        )

    for name, fields in _BOM_PROFILES.items():
        built = getattr(profiles, name)
        assert built is not None, f"{name}: the BOM data still forms the profile"
        assert built.model_dump(include=set(fields)) == fields
    assert profiles.ai_transparency is None
    assert profiles.network_infrastructure is None
    notes = [str(w.message) for w in caught if "is not an object of fields" in str(w.message)]
    assert len(notes) == (0 if value is None else len(sections))
    if value is not None:
        assert "Profile section 'cloud'" in " ".join(notes)


_SBOM_PATH = "/home/vendor/build/out/device-sbom.cdx.json"


def _lifecycle(vendor_template):
    inventory = SystemInventory(sbom_ref=_SBOM_PATH, sbom_format="cyclonedx")
    profiles = SecurityProfilesFactory().build_from_inventory(
        inventory, vendor_template=vendor_template, tier_level=3
    )
    return profiles.lifecycle.model_dump(exclude_none=True)


def test_lifecycle_names_the_sbom_in_bom_references_by_file_name():
    """The factory used to store the path as given, a path on the vendor's machine."""
    lifecycle = _lifecycle({"lifecycle": {"eol_date": "2032-12-31"}})

    assert lifecycle["bom_references"] == {
        "sbom": {"path": "device-sbom.cdx.json", "format": "cyclonedx"}
    }
    assert _SBOM_PATH not in str(lifecycle)
    assert not {"sbom_ref", "sbom_format"} & lifecycle.keys()


def test_lifecycle_keeps_the_sbom_reference_the_template_gives():
    references = {
        "sbom": {"path": "./bom/device-sbom.json", "format": "spdx"},
        "vex": "./bom/device-vex.json",
    }

    lifecycle = _lifecycle({"lifecycle": {"bom_references": copy.deepcopy(references)}})

    assert lifecycle["bom_references"] == references


def test_kernel_hardening_table_keeps_the_security_profile():
    """The wizard and Markdown table give rows; a list used to drop the whole profile."""
    from techfacts.cli.md_parser import parse_markdown_string

    template = parse_markdown_string(
        "## Security\n\n- **TLS Enforced:** Yes\n\n"
        "## Kernel Hardening\n\n| Flag | Enabled | Notes |\n|---|---|---|\n"
        "| ASLR | Yes | full randomization |\n| PIE | No | |\n| SELinux | TBD | |\n"
    )

    with warnings.catch_warnings():
        warnings.simplefilter("error")
        profiles = SecurityProfilesFactory().build_from_inventory(
            SystemInventory(), template["security_profiles"]
        )

    assert profiles.security.tls_enforced is True
    assert profiles.security.kernel_hardening_flags == {
        "ASLR": {"enabled": True, "notes": "full randomization"},
        "PIE": {"enabled": False},
    }


# --------------------------------------------------------------------------
# _sanitize_template_data: unanswered list items and rows
# --------------------------------------------------------------------------


def test_sanitize_list_text_keeps_only_the_answers():
    """ "SSH, TBD, TODO: e.g., VPN, RDP" names one method: the hint lists examples."""
    from techfacts.models.artifact import ConnectivityProfile

    data = {"remote_access_methods": "SSH, TBD, TODO: e.g., VPN, RDP"}

    result = _sanitize_template_data(data, ConnectivityProfile.model_fields)

    assert result["remote_access_methods"] == ["SSH"]


def test_sanitize_gives_a_row_a_blank_for_required_text_it_lacks():
    """A row left partly unanswered stays in its list, so the profile keeps its other rows."""
    from techfacts.models.artifact import ConnectivityProfile

    data = {"network_requirements": [{"direction": "inbound", "port_range": "443"}]}

    result = _sanitize_template_data(data, ConnectivityProfile.model_fields)

    assert result["network_requirements"] == [
        {"direction": "inbound", "port_range": "443", "purpose": ""}
    ]


def test_sanitize_claims_only_gives_a_row_no_blank():
    from techfacts.models.artifact import ConnectivityProfile

    data = {"network_requirements": [{"direction": "inbound", "port_range": "443"}]}

    result = _sanitize_template_data(data, ConnectivityProfile.model_fields, strict=True)

    assert result["network_requirements"] == [{"direction": "inbound", "port_range": "443"}]
