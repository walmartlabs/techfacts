# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""tf-sign, tf-verify, tf-validate --public-key and tf-generate --sign."""

import contextlib
import copy
import json
import os
import signal
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from click.testing import CliRunner

from techfacts.cli.commands import generate_cmd
from techfacts.cli.commands.generate_cmd import generate
from techfacts.cli.sign import main as sign_main
from techfacts.cli.validate import main as validate_main
from techfacts.cli.verify import main as verify_main
from techfacts.cli.verify import parse_key_spec
from techfacts.crypto import signer
from techfacts.crypto.signer import CryptoSigner
from techfacts.version import SCHEMA_URL

_REPO_ROOT = Path(__file__).resolve().parents[3]
_TEMPLATE = _REPO_ROOT / "examples" / "templates" / "ot-siemens-s7-1500-plc-intent-only.md"

_ARTIFACT = {
    "$schema": SCHEMA_URL,
    "meta": {"assurance_level": "SELF_ATTESTED", "baseline_standards": ["TF_CORE_V1"]},
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0"},
    "vendor_governance": {"sdlc_attestation": True},
    "components": [
        {
            "name": "Gateway OS",
            "type": "OPERATING_SYSTEM",
            "inheritance": ["TF_CORE_V1"],
            "security_profiles": {},
        }
    ],
}


@pytest.fixture
def keys(tmp_path):
    """Vendor and auditor key pairs on disk: {party: (private_path, public_path)}."""
    pairs = {}
    for party in ("vendor", "auditor"):
        private_path = tmp_path / f"{party}-private.pem"
        public_path = tmp_path / f"{party}-public.pem"
        CryptoSigner.ensure_keypair(private_path, public_path)
        pairs[party] = (private_path, public_path)
    return pairs


@pytest.fixture
def artifact_path(tmp_path):
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps(_ARTIFACT), encoding="utf-8")
    return path


def _invoke(command, *args):
    return CliRunner().invoke(command, [str(arg) for arg in args])


def _sign(artifact_path, private_path, *args):
    result = _invoke(sign_main, artifact_path, "--key", private_path, *args)
    assert result.exit_code == 0, result.output
    return result


def _sign_as_auditor(artifact_path, keys):
    return _sign(artifact_path, keys["auditor"][0], "--role", "auditor", "--identity", "Audit Firm")


def _verify(artifact_path, *args):
    result = _invoke(verify_main, artifact_path, "--json", *args)
    return result, json.loads(result.output)


def _validate(artifact_path, *args):
    result = _invoke(validate_main, artifact_path, "--json", "--no-strict", *args)
    return result, json.loads(result.output)


def _check(report, name):
    return next(check for check in report["checks"] if check["name"] == name)


def _signatures(path):
    return json.loads(path.read_text(encoding="utf-8"))["meta"]["signatures"]


# tf-sign and tf-verify


def test_sign_then_verify(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])

    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 0, report
    assert report["valid"] is True
    [entry] = report["signatures"]
    assert entry["status"] == "valid"
    assert entry["role"] == "vendor"
    assert entry["signer_identity"] == "Acme"  # defaults to product_identity.vendor


def test_tampered_artifact_fails(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])
    data = json.loads(artifact_path.read_text(encoding="utf-8"))
    data["product_identity"]["version"] = "9.9"
    artifact_path.write_text(json.dumps(data), encoding="utf-8")

    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 1
    assert report["signatures"][0]["status"] == "invalid"


def _role_key(role, keys, party=None):
    return ("-k", f"{role}={keys[party or role][1]}")


def test_two_parties_with_role_bound_keys(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])
    _sign_as_auditor(artifact_path, keys)

    result, report = _verify(artifact_path, *_role_key("vendor", keys), *_role_key("auditor", keys))

    assert result.exit_code == 0, report
    assert [s["status"] for s in report["signatures"]] == ["valid", "valid"]


def test_vendor_key_cannot_stand_in_for_the_auditor(artifact_path, keys):
    # The vendor signs a second time and claims the auditor role
    _sign(artifact_path, keys["vendor"][0])
    _sign(artifact_path, keys["vendor"][0], "--role", "auditor", "--identity", "Audit Firm")

    result, report = _verify(artifact_path, *_role_key("vendor", keys), *_role_key("auditor", keys))

    assert result.exit_code == 1
    assert [s["status"] for s in report["signatures"]] == ["valid", "valid"]
    assert report["problems"] == [f"No valid signature from {keys['auditor'][1]}"]


def test_role_bound_key_that_signed_as_another_role_fails(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])

    result, report = _verify(artifact_path, *_role_key("auditor", keys, party="vendor"))

    assert result.exit_code == 1
    assert report["signatures"][0]["status"] == "valid"
    assert report["problems"] == [
        f"No valid auditor signature from {keys['vendor'][1]} (it signed as vendor)"
    ]


@pytest.mark.parametrize(
    ("spec", "expected"),
    [
        ("keys/vendor.pem", (None, Path("keys/vendor.pem"))),
        ("auditor=keys/audit.pem", ("auditor", Path("keys/audit.pem"))),
        ("third_party=a=b.pem", ("third_party", Path("a=b.pem"))),
        ("notary=keys/n.pem", (None, Path("notary=keys/n.pem"))),
        ("vendor=~/k.pem", ("vendor", Path.home() / "k.pem")),
        # A user this system does not have: the path stays as typed, and the
        # exists check names the missing file
        ("~no-such-user-tf/k.pem", (None, Path("~no-such-user-tf/k.pem"))),
    ],
)
def test_parse_key_spec(spec, expected):
    assert parse_key_spec(spec) == expected


@pytest.mark.parametrize("spec", ["", "auditor="])
def test_parse_key_spec_needs_a_path(spec):
    with pytest.raises(ValueError, match="no key file"):
        parse_key_spec(spec)


@pytest.mark.parametrize(
    ("spec", "message"), [("auditor=", "no key file"), ("auditor={missing}", "is not a file")]
)
def test_bad_key_argument_is_a_usage_error(artifact_path, tmp_path, spec, message):
    result = _invoke(verify_main, artifact_path, "-k", spec.format(missing=tmp_path / "x.pem"))

    assert result.exit_code == 2
    assert message in result.output


def test_unverified_extra_signature_does_not_fail(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])
    _sign_as_auditor(artifact_path, keys)

    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 0
    assert report["problems"] == []


def test_supplied_key_without_a_signature_fails(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])

    result, report = _verify(artifact_path, "--public-key", keys["auditor"][1])

    assert result.exit_code == 1
    assert report["signatures"][0]["status"] == "unverified"


def test_entry_naming_another_key_is_unverified(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])
    data = json.loads(artifact_path.read_text(encoding="utf-8"))
    data["meta"]["signatures"][0]["public_key_fingerprint"] = "0" * 64
    artifact_path.write_text(json.dumps(data), encoding="utf-8")

    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 1
    assert report["signatures"][0]["status"] == "unverified"
    assert report["problems"] == [f"No valid signature from {keys['vendor'][1]}"]


def test_entry_in_an_unsupported_format_does_not_fail(artifact_path, keys):
    # Another signer used an algorithm this version does not know
    _sign(artifact_path, keys["vendor"][0])
    data = json.loads(artifact_path.read_text(encoding="utf-8"))
    data["meta"]["signatures"].append(
        {
            "algorithm": "ML-DSA-65",
            "value": "AAAA",
            "public_key_ref": "https://lab.example/key.pem",
            "role": "auditor",
            "signer_identity": "Lab",
            "timestamp": "2026-11-24T12:00:00Z",
        }
    )
    artifact_path.write_text(json.dumps(data), encoding="utf-8")

    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 0, report
    assert [s["status"] for s in report["signatures"]] == ["valid", "unverified"]


def test_unsigned_artifact_fails(artifact_path, keys):
    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 1
    assert report["signatures"] == []


def test_max_age_rejects_old_signatures(artifact_path, keys):
    signed = CryptoSigner.sign_artifact(
        _ARTIFACT,
        keys["vendor"][0].read_bytes(),
        role="vendor",
        signer_identity="Acme",
        timestamp=datetime(2020, 1, 1, tzinfo=UTC),
    )
    artifact_path.write_text(json.dumps(signed), encoding="utf-8")
    public_key = ("--public-key", keys["vendor"][1])

    too_old, report = _verify(artifact_path, *public_key, "--max-age", "30")
    within_limit, _ = _verify(artifact_path, *public_key, "--max-age", "100000")

    assert too_old.exit_code == 1
    assert any("days old" in problem for problem in report["problems"])
    assert within_limit.exit_code == 0


def test_max_age_rejects_signatures_dated_in_the_future(artifact_path, keys):
    signed = CryptoSigner.sign_artifact(
        _ARTIFACT,
        keys["vendor"][0].read_bytes(),
        role="vendor",
        signer_identity="Acme",
        timestamp=datetime.now(UTC) + timedelta(days=1),
    )
    artifact_path.write_text(json.dumps(signed), encoding="utf-8")

    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1], "--max-age", "30")

    assert result.exit_code == 1
    assert any("dated in the future" in problem for problem in report["problems"])


# Tries to clear the screen, reverse the text direction and show a check mark
_HOSTILE_IDENTITY = chr(27) + "[2J Evil " + chr(0x202E) + " :white_check_mark:"


def _assert_neutralized(output):
    assert "Evil" in output  # the identity reached the captured output
    assert chr(27) not in output
    assert chr(0x202E) not in output
    assert output.count(chr(0xFFFD)) >= 2
    assert chr(0x2705) not in output  # no emoji substitution


def test_verify_report_neutralizes_a_hostile_identity(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0], "--identity", _HOSTILE_IDENTITY)

    table = _invoke(verify_main, artifact_path, "--public-key", keys["vendor"][1])
    _, report = _verify(artifact_path, "--public-key", keys["vendor"][1])

    assert table.exit_code == 0, table.output
    _assert_neutralized(table.output)
    assert report["signatures"][0]["signer_identity"] == _HOSTILE_IDENTITY


def test_validate_report_neutralizes_a_hostile_identity(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0], "--identity", _HOSTILE_IDENTITY)

    table = _invoke(validate_main, artifact_path, "--no-strict", "--public-key", keys["vendor"][1])

    assert table.exit_code == 0, table.output
    _assert_neutralized(table.output)


def test_sign_output_neutralizes_a_hostile_identity(artifact_path, keys):
    result = _sign(artifact_path, keys["vendor"][0], "--identity", _HOSTILE_IDENTITY)

    _assert_neutralized(result.output)
    assert _signatures(artifact_path)[0]["signer_identity"] == _HOSTILE_IDENTITY


def test_verify_rejects_duplicate_member_names(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])
    text = artifact_path.read_text(encoding="utf-8")
    artifact_path.write_text(text.replace('"version": "1.0"', '"version": "1.0", "version": "6.6"'))

    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 1
    assert "Duplicate member name" in report["error"]


def test_sign_requires_identity_for_other_roles(artifact_path, keys):
    result = _invoke(sign_main, artifact_path, "--key", keys["auditor"][0], "--role", "auditor")

    assert result.exit_code == 2
    assert "--identity" in result.output


def test_sign_refuses_an_invalid_artifact(tmp_path, keys):
    path = tmp_path / "broken.json"
    path.write_text(json.dumps({"meta": {}}), encoding="utf-8")

    result = _invoke(sign_main, path, "--key", keys["vendor"][0])

    assert result.exit_code == 1
    assert json.loads(path.read_text(encoding="utf-8")) == {"meta": {}}


def test_sign_output_leaves_the_input_unchanged(artifact_path, tmp_path, keys):
    original = artifact_path.read_text(encoding="utf-8")
    output = tmp_path / "signed.json"

    _sign(artifact_path, keys["vendor"][0], "--output", output)

    assert artifact_path.read_text(encoding="utf-8") == original
    assert len(_signatures(output)) == 1


def test_sign_replace_drops_existing_signatures(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])
    _sign_as_auditor(artifact_path, keys)

    _sign(artifact_path, keys["vendor"][0], "--replace")

    assert [s["role"] for s in _signatures(artifact_path)] == ["vendor"]


# Explicit private keys: tf-sign --key and tf-generate --key-file

posix_only = pytest.mark.skipif(os.name != "posix", reason="POSIX FIFOs, owners and modes")


class _Hung(BaseException):
    """Raised when a read blocks; no handler for Exception swallows it."""


@contextlib.contextmanager
def _fails_if_blocked(seconds=5):
    """Interrupt a read that blocks, such as an open of a FIFO with no writer."""

    def interrupt(signum, frame):
        raise _Hung(f"blocked for {seconds} seconds")

    previous = signal.signal(signal.SIGALRM, interrupt)
    signal.alarm(seconds)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, previous)


def _fake_key_owner(monkeypatch, owner, user=1000):
    """Make every opened file look owned by ``owner`` and this process run as ``user``."""
    real_fstat = os.fstat

    def fstat(fd):
        fields = list(real_fstat(fd)[:10])
        fields[4] = owner  # st_uid
        return os.stat_result(fields)

    monkeypatch.setattr("techfacts.crypto.signer.os.fstat", fstat)
    monkeypatch.setattr("techfacts.crypto.signer.os.geteuid", lambda: user, raising=False)


@posix_only
def test_sign_refuses_a_key_that_is_a_fifo(artifact_path, tmp_path):
    fifo = tmp_path / "key.pem"
    os.mkfifo(fifo)
    original = artifact_path.read_text(encoding="utf-8")

    with _fails_if_blocked():
        result = _invoke(sign_main, artifact_path, "--key", fifo)

    assert result.exit_code == 1
    assert "not a regular file" in result.output
    assert artifact_path.read_text(encoding="utf-8") == original


@posix_only
@pytest.mark.parametrize(("owner", "accepted"), [(0, True), (4242, False)], ids=["root", "other"])
def test_sign_refuses_a_key_another_user_owns(artifact_path, keys, monkeypatch, owner, accepted):
    _fake_key_owner(monkeypatch, owner)
    original = artifact_path.read_text(encoding="utf-8")

    result = _invoke(sign_main, artifact_path, "--key", keys["vendor"][0])

    if accepted:
        assert result.exit_code == 0, result.output
        assert len(_signatures(artifact_path)) == 1
    else:
        assert result.exit_code == 1
        assert "another user owns it" in result.output
        assert artifact_path.read_text(encoding="utf-8") == original


@posix_only
def test_sign_warns_about_a_key_other_users_can_read(artifact_path, keys):
    keys["vendor"][0].chmod(0o644)

    result = _sign(artifact_path, keys["vendor"][0])

    assert "other users can read" in result.output
    assert stat.S_IMODE(keys["vendor"][0].stat().st_mode) == 0o644


# tf-validate --public-key


def test_validate_passes_a_valid_signature(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])

    result, report = _validate(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 0, report
    assert _check(report, "Signature 1 (vendor)")["status"] == "pass"


def test_validate_fails_a_tampered_signature(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])
    data = json.loads(artifact_path.read_text(encoding="utf-8"))
    data["product_identity"]["product_name"] = "Other"
    artifact_path.write_text(json.dumps(data), encoding="utf-8")

    result, report = _validate(artifact_path, "--public-key", keys["vendor"][1])

    assert result.exit_code == 1
    assert _check(report, "Signature 1 (vendor)")["status"] == "fail"


def test_validate_without_a_key_warns_that_signatures_are_unverified(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])

    result, report = _validate(artifact_path)

    assert result.exit_code == 0
    check = _check(report, "Signatures")
    assert check["status"] == "warn"
    assert "not verified" in check["message"]


def test_validate_fails_when_a_supplied_key_signed_nothing(artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])

    result, report = _validate(artifact_path, "--public-key", keys["auditor"][1])

    assert result.exit_code == 1
    assert _check(report, "Signature 1 (vendor)")["status"] == "info"
    assert _check(report, "Public Key: auditor-public.pem")["status"] == "fail"


# tf-generate --sign


@pytest.fixture
def home(tmp_path, monkeypatch):
    home = tmp_path / "home"
    home.mkdir()
    monkeypatch.setenv("HOME", str(home))
    # The template's BOM paths resolve against the repo root
    monkeypatch.chdir(_REPO_ROOT)
    return home


def _generate(output, *args):
    result = _invoke(
        generate,
        *("--input", _TEMPLATE, "--baseline", "TF_CORE_V1", "--no-interactive"),
        *("--output", output, *args),
    )
    assert result.exit_code == 0, result.output
    return result


def test_generate_creates_then_reuses_the_default_key(home, tmp_path):
    keys_dir = home / ".techfacts" / "keys"

    _generate(tmp_path / "first.json")
    private_key = (keys_dir / "ed25519-private.pem").read_bytes()
    _generate(tmp_path / "second.json")

    assert stat.S_IMODE((keys_dir / "ed25519-private.pem").stat().st_mode) == 0o600
    assert (keys_dir / "ed25519-private.pem").read_bytes() == private_key
    for name in ("first.json", "second.json"):
        result, report = _verify(tmp_path / name, "--public-key", keys_dir / "ed25519-public.pem")
        assert result.exit_code == 0, report


def test_generate_signs_with_the_key_file(home, tmp_path, keys):
    output = tmp_path / "artifact.json"

    _generate(output, "--key-file", keys["vendor"][0])

    result, report = _verify(output, "--public-key", keys["vendor"][1])
    assert result.exit_code == 0, report
    assert report["signatures"][0]["signer_identity"] == "Siemens AG"
    assert not (home / ".techfacts" / "keys").exists()


def _generate_fails(output, *args):
    result = _invoke(
        generate,
        *("--input", _TEMPLATE, "--baseline", "TF_CORE_V1", "--no-interactive"),
        *("--output", output, *args),
    )
    assert result.exit_code == 1, result.output
    assert not output.exists()
    return " ".join(result.output.split())


@posix_only
def test_generate_refuses_a_key_file_that_is_a_fifo(home, tmp_path):
    fifo = tmp_path / "key.pem"
    os.mkfifo(fifo)

    with _fails_if_blocked():
        output = _generate_fails(tmp_path / "artifact.json", "--key-file", fifo)

    assert "not a regular file" in output


@posix_only
def test_generate_refuses_a_key_file_another_user_owns(home, tmp_path, keys, monkeypatch):
    _fake_key_owner(monkeypatch, 4242)

    output = _generate_fails(tmp_path / "artifact.json", "--key-file", keys["vendor"][0])

    assert "another user owns it" in output


@posix_only
def test_generate_signs_with_the_default_key_it_checked(home, tmp_path, monkeypatch):
    planted_pem = CryptoSigner.generate_keypair("Ed25519")[0]
    planted = tmp_path / "planted.pem"
    planted.write_bytes(planted_pem)
    real_read = signer._read_own_private_key

    def read_then_swap(path):
        # Someone replaces the checked key with a link to their own key
        pem = real_read(path)
        path.unlink()
        path.symlink_to(planted)
        return pem

    monkeypatch.setattr("techfacts.crypto.signer._read_own_private_key", read_then_swap)
    keys_dir = home / ".techfacts" / "keys"
    _generate(tmp_path / "first.json")  # creates the default key
    own_pem = (keys_dir / "ed25519-private.pem").read_bytes()

    signed = generate_cmd.sign_document(copy.deepcopy(_ARTIFACT), None)

    fingerprint = signed["meta"]["signatures"][-1]["public_key_fingerprint"]
    assert fingerprint == CryptoSigner.get_key_fingerprint(own_pem, is_private=True)
    assert fingerprint != CryptoSigner.get_key_fingerprint(planted_pem, is_private=True)


@posix_only
@pytest.mark.parametrize("linked", ["techfacts", "keys"])
def test_generate_refuses_a_linked_default_key_directory(home, tmp_path, linked):
    shared = tmp_path / "shared"
    shared.mkdir()
    if linked == "techfacts":
        (home / ".techfacts").symlink_to(shared)
    else:
        (home / ".techfacts").mkdir()
        (home / ".techfacts" / "keys").symlink_to(shared)

    output = _generate_fails(tmp_path / "artifact.json")

    assert "symbolic link" in output
    assert list(shared.iterdir()) == []


def test_generate_creates_a_missing_home_for_the_default_key(home, tmp_path):
    home.rmdir()

    signed = generate_cmd.sign_document(copy.deepcopy(_ARTIFACT), None)

    assert (home / ".techfacts" / "keys" / "ed25519-private.pem").is_file()
    assert len(signed["meta"]["signatures"]) == 1


# A key path that starts with ~. A shell leaves the ~ as typed when the path
# is quoted ("~/keys/a.pem") or follows = (--key=~/keys/a.pem).


def _typed_from_home(home, key):
    """Move ``key`` into the home folder and return its path as typed there: ~/keys/NAME."""
    keys_dir = home / "keys"
    keys_dir.mkdir(exist_ok=True)
    key.rename(keys_dir / key.name)
    return f"~/keys/{key.name}"


def test_sign_reads_a_key_path_in_the_home_folder(home, artifact_path, keys):
    typed = _typed_from_home(home, keys["vendor"][0])

    _sign(artifact_path, typed)

    result, report = _verify(artifact_path, "--public-key", keys["vendor"][1])
    assert result.exit_code == 0, report


def test_validate_reads_a_public_key_path_in_the_home_folder(home, artifact_path, keys):
    _sign(artifact_path, keys["vendor"][0])
    typed = _typed_from_home(home, keys["vendor"][1])

    result = _invoke(validate_main, artifact_path, "--json", "--no-strict", "--public-key", typed)

    assert result.exit_code == 0, result.output
    assert _check(json.loads(result.output), "Signature 1 (vendor)")["status"] == "pass"


def test_generate_reads_a_key_file_path_in_the_home_folder(home, tmp_path, keys):
    output = tmp_path / "artifact.json"
    typed = _typed_from_home(home, keys["vendor"][0])

    _generate(output, f"--key-file={typed}")

    result, report = _verify(output, "--public-key", keys["vendor"][1])
    assert result.exit_code == 0, report
    assert not (home / ".techfacts" / "keys").exists()


def test_a_key_path_in_the_home_folder_of_no_such_user_is_a_missing_file(artifact_path):
    result = _invoke(sign_main, artifact_path, "--key", "~no-such-techfacts-user/key.pem")

    assert result.exit_code == 2
    assert "does not exist" in result.output
