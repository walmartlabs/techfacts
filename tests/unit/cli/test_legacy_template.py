# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Templates with the removed vulnerability_disclosure section keep their data."""

import copy
import json
import warnings

from techfacts.cli.commands.generate_cmd import load_vendor_template
from techfacts.cli.legacy_template import _DISCLOSURE_FIELDS, move_vulnerability_disclosure
from techfacts.cli.profile_factory import SecurityProfilesFactory
from techfacts.cli.workflows.artifact_builder import ArtifactBuilder
from techfacts.models.artifact import ComplianceProfile
from techfacts.validation.file_loaders import SystemInventory

_IDENTITY = {
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "vendor_governance": {"certifications": [], "sdlc_attestation": True},
}


def test_every_old_key_names_a_compliance_field():
    """A typo in the mapping would drop the value without a word."""
    assert set(_DISCLOSURE_FIELDS.values()) <= set(ComplianceProfile.model_fields)


def test_template_without_section_is_returned_unchanged():
    template = {**_IDENTITY, "security_profiles": {"compliance": {"security_contact": "a@b.c"}}}
    move = move_vulnerability_disclosure(template)
    assert move.template is template
    assert move.moved == []
    assert move.ignored == []
    assert move.conflicts == []
    assert move.unreadable is False


def test_moves_fields_under_security_profiles_with_new_names():
    template = {
        **_IDENTITY,
        "vulnerability_disclosure": {
            "contact_email": "psirt@acme.example.com",
            "policy_url": "https://acme.example.com/security.txt",
            "pgp_key_id": "0x1234ABCD",
            "iso_29147": True,
            "coordinated_disclosure_window_days": 90,
        },
        "security_profiles": {"connectivity": {"network_required": True}},
    }
    original = copy.deepcopy(template)

    move = move_vulnerability_disclosure(template)

    assert move.ignored == []
    assert move.conflicts == []
    upgraded = move.template
    assert "vulnerability_disclosure" not in upgraded
    assert upgraded["security_profiles"]["compliance"] == {
        "vulnerability_disclosure_policy_url": "https://acme.example.com/security.txt",
        "security_contact": "psirt@acme.example.com",
        "pgp_key_id": "0x1234ABCD",
        "iso_29147_compliant": True,
        "coordinated_disclosure_window_days": 90,
    }
    assert set(move.moved) == set(upgraded["security_profiles"]["compliance"])
    assert upgraded["security_profiles"]["connectivity"] == {"network_required": True}
    assert template == original, "the input template must not change"


def test_filled_compliance_values_win_over_the_old_section():
    template = {
        **_IDENTITY,
        "vulnerability_disclosure": {
            "contact_email": "old@acme.example.com",
            "policy_url": "https://acme.example.com/old-policy",
            "iso_29147": True,
        },
        "security_profiles": {
            "compliance": {
                "security_contact": "psirt@acme.example.com",
                # The old default template shipped these unfilled values
                "vulnerability_disclosure_policy_url": "TODO: URL to your policy",
                "iso_29147_compliant": False,
            }
        },
    }

    move = move_vulnerability_disclosure(template)

    compliance = move.template["security_profiles"]["compliance"]
    assert compliance["security_contact"] == "psirt@acme.example.com"
    assert (
        compliance["vulnerability_disclosure_policy_url"] == "https://acme.example.com/old-policy"
    )
    assert compliance["iso_29147_compliant"] is True
    assert sorted(move.moved) == ["iso_29147_compliant", "vulnerability_disclosure_policy_url"]
    assert move.conflicts == ["security_contact"], "the old contact is reported, not lost"


def test_matching_values_are_neither_moved_nor_conflicts():
    move = move_vulnerability_disclosure(
        {
            **_IDENTITY,
            "vulnerability_disclosure": {"contact": "psirt@acme.example.com", "iso_29147": False},
            "compliance": {
                "security_contact": "psirt@acme.example.com",
                "iso_29147_compliant": False,
            },
        }
    )
    assert move.moved == []
    assert move.conflicts == []


def test_unfilled_old_values_are_not_moved():
    template = {
        **_IDENTITY,
        "vulnerability_disclosure": {
            "contact_email": "TODO: security@example.com",
            "policy_url": "",
            "pgp_key_id": None,
        },
        "security_profiles": {},
    }

    move = move_vulnerability_disclosure(template)

    assert move.moved == []
    assert move.ignored == []
    assert "vulnerability_disclosure" not in move.template
    assert "compliance" not in move.template["security_profiles"]


def test_a_no_in_the_old_section_moves():
    """False only means "not filled in" on the compliance side (see _replaceable)."""
    move = move_vulnerability_disclosure(
        {**_IDENTITY, "vulnerability_disclosure": {"iso_29147": False}, "security_profiles": {}}
    )
    assert move.template["security_profiles"]["compliance"] == {"iso_29147_compliant": False}
    assert move.moved == ["iso_29147_compliant"]


def test_policy_url_wins_over_the_other_url_aliases():
    template = {
        **_IDENTITY,
        "vulnerability_disclosure": {
            "vdp_url": "https://acme.example.com/report",
            "policy_url": "https://acme.example.com/security.txt",
        },
    }

    move = move_vulnerability_disclosure(template)

    assert move.template["compliance"] == {
        "vulnerability_disclosure_policy_url": "https://acme.example.com/security.txt"
    }
    assert move.moved == ["vulnerability_disclosure_policy_url"]


def test_top_level_profiles_layout():
    """Without a security_profiles section, profiles sit at the top level."""
    template = {
        **_IDENTITY,
        "vulnerability_disclosure": {"contact": "psirt@acme.example.com"},
        "compliance": {"assurance_level": "third_party_audited"},
    }

    move = move_vulnerability_disclosure(template)

    assert move.template["compliance"] == {
        "assurance_level": "third_party_audited",
        "security_contact": "psirt@acme.example.com",
    }
    assert move.moved == ["security_contact"]
    assert template["compliance"] == {"assurance_level": "third_party_audited"}


def test_non_dict_section_is_dropped_and_reported():
    move = move_vulnerability_disclosure({**_IDENTITY, "vulnerability_disclosure": "n/a"})
    assert "vulnerability_disclosure" not in move.template
    assert move.moved == []
    assert move.ignored == []
    assert move.unreadable is True


def test_pgp_key_alias_moves():
    move = move_vulnerability_disclosure(
        {**_IDENTITY, "vulnerability_disclosure": {"pgp_key": "0x1234ABCD"}}
    )
    assert move.template["compliance"] == {"pgp_key_id": "0x1234ABCD"}
    assert move.moved == ["pgp_key_id"]


def test_compliance_names_in_the_old_section_move_and_win():
    """A half-migrated section may already use the compliance field names."""
    move = move_vulnerability_disclosure(
        {
            **_IDENTITY,
            "vulnerability_disclosure": {
                "contact_email": "old@acme.example.com",
                "security_contact": "psirt@acme.example.com",
                "assurance_level": "third_party_audited",
            },
        }
    )
    assert move.template["compliance"] == {
        "security_contact": "psirt@acme.example.com",
        "assurance_level": "third_party_audited",
    }
    assert sorted(move.moved) == ["assurance_level", "security_contact"]
    assert move.ignored == []
    assert move.conflicts == []


def test_keys_without_a_compliance_field_are_reported():
    move = move_vulnerability_disclosure(
        {
            **_IDENTITY,
            "vulnerability_disclosure": {
                "contact_email": "psirt@acme.example.com",
                "bug_bounty_url": "https://acme.example.com/bounty",
                "response_sla": "",
                "_comment": "Filled in by the PSIRT",
            },
        }
    )
    assert move.template["compliance"] == {"security_contact": "psirt@acme.example.com"}
    assert move.moved == ["security_contact"]
    assert move.ignored == ["bug_bounty_url"], "blank values and _comment notes carry no data"


def test_null_security_profiles_lists_profiles_at_the_top_level():
    """tf-generate builds the profiles from where the move put them."""
    move = move_vulnerability_disclosure(
        {
            **_IDENTITY,
            "vulnerability_disclosure": {"contact_email": "psirt@acme.example.com"},
            "security_profiles": None,
        }
    )
    assert move.template["compliance"] == {"security_contact": "psirt@acme.example.com"}
    assert move.moved == ["security_contact"]

    profiles = ArtifactBuilder()._build_security_profiles(
        SystemInventory(), move.template, tier_level=3
    )
    assert profiles.compliance is not None
    assert profiles.compliance.security_contact == "psirt@acme.example.com"


def _load(tmp_path, capsys, template):
    path = tmp_path / "legacy.json"
    path.write_text(json.dumps(template), encoding="utf-8")
    loaded = load_vendor_template(str(path))
    return loaded, " ".join(capsys.readouterr().out.split())


def test_load_vendor_template_moves_the_section_and_says_so(tmp_path, capsys):
    template, out = _load(
        tmp_path,
        capsys,
        {
            **_IDENTITY,
            "vulnerability_disclosure": {
                "contact_email": "psirt@acme.example.com",
                "policy_url": "https://acme.example.com/security.txt",
            },
            "security_profiles": {},
        },
    )

    assert template["security_profiles"]["compliance"] == {
        "vulnerability_disclosure_policy_url": "https://acme.example.com/security.txt",
        "security_contact": "psirt@acme.example.com",
    }
    assert "removed vulnerability_disclosure section" in out
    assert "vulnerability_disclosure_policy_url, security_contact" in out


def test_load_vendor_template_names_ignored_keys(tmp_path, capsys):
    _, out = _load(
        tmp_path,
        capsys,
        {
            **_IDENTITY,
            "vulnerability_disclosure": {"[bold]bounty[/bold]": "https://acme.example.com"},
        },
    )
    assert "ignored these keys" in out
    assert "[bold]bounty[/bold]" in out, "template keys are printed as text, not Rich markup"


def test_load_vendor_template_names_conflicts(tmp_path, capsys):
    _, out = _load(
        tmp_path,
        capsys,
        {
            **_IDENTITY,
            "vulnerability_disclosure": {"contact": "old@acme.example.com"},
            "security_profiles": {"compliance": {"security_contact": "psirt@acme.example.com"}},
        },
    )
    assert "different values for security_contact" in out
    assert "kept the compliance profile's values" in out


def test_load_vendor_template_reports_a_section_that_is_not_an_object(tmp_path, capsys):
    _, out = _load(tmp_path, capsys, {**_IDENTITY, "vulnerability_disclosure": ["psirt@x"]})
    assert "ignored the removed vulnerability_disclosure section" in out


def test_load_vendor_template_current_format_prints_nothing(tmp_path, capsys):
    _, out = _load(tmp_path, capsys, {**_IDENTITY, "security_profiles": {}})
    assert "vulnerability_disclosure" not in out


def test_moved_contact_survives_a_rejected_standard(tmp_path, capsys):
    """The moved fields share the compliance profile with values the schema may reject."""
    template, _ = _load(
        tmp_path,
        capsys,
        {
            **_IDENTITY,
            "vulnerability_disclosure": {
                "contact_email": "psirt@acme.example.com",
                "policy_url": "https://acme.example.com/security.txt",
            },
            "security_profiles": {
                "compliance": {"security_standards_compliance": ["ISASecure CSA"]}
            },
        },
    )

    with warnings.catch_warnings(record=True) as caught:
        warnings.simplefilter("always")
        profiles = SecurityProfilesFactory().build_from_inventory(
            SystemInventory(), vendor_template=template["security_profiles"], tier_level=3
        )

    compliance = profiles.compliance
    assert compliance is not None
    assert compliance.security_contact == "psirt@acme.example.com"
    assert str(compliance.vulnerability_disclosure_policy_url) == (
        "https://acme.example.com/security.txt"
    )
    assert compliance.security_standards_compliance == []
    assert any("ISASecure CSA" in str(w.message) for w in caught)
