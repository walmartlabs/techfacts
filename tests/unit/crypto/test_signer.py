# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Signing and verification of meta.signatures (techfacts.crypto.signer)."""

import base64
import contextlib
import copy
import json
import os
import re
import signal
import stat
from datetime import UTC, datetime

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa

from techfacts.crypto.canonical import parse_json
from techfacts.crypto.signer import CryptoSigner, _write_new_file
from techfacts.exceptions import SignatureError
from techfacts.models.artifact import SignerRole, TechFactsArtifact
from techfacts.version import SCHEMA_URL

_ARTIFACT = {
    "$schema": SCHEMA_URL,
    "meta": {
        "report_uuid": "550e8400-e29b-41d4-a716-446655440000",
        "generated_at": "2026-11-24T12:00:00Z",
        "assurance_level": "SELF_ATTESTED",
        "baseline_standards": ["TF_CORE_V1"],
        "signatures": [],
    },
    "product_identity": {"vendor": "Acme", "product_name": "Gateway", "version": "1.0.0"},
    "vendor_governance": {"sdlc_attestation": True},
    "components": [
        {
            "name": "Gateway OS",
            "type": "OPERATING_SYSTEM",
            "inheritance": ["TF_CORE_V1"],
            "baseline_compliance": {"TF_CORE_V1": 80.0},
            "security_profiles": {},
        }
    ],
}


@pytest.fixture(scope="module")
def vendor_keys():
    return CryptoSigner.generate_keypair("Ed25519")


@pytest.fixture(scope="module")
def auditor_keys():
    return CryptoSigner.generate_keypair("Ed25519")


@pytest.fixture(scope="module")
def rsa_keys():
    return CryptoSigner.generate_keypair("RSA-4096")


def _sign(artifact, private_pem, role="vendor", identity="Acme", **kwargs):
    return CryptoSigner.sign_artifact(
        artifact, private_pem, role=role, signer_identity=identity, **kwargs
    )


def _statuses(artifact, *public_pems):
    return [r.status for r in CryptoSigner.verify_signatures(artifact, public_pems)]


def _sign_entry(artifact, private_pem, **fields):
    """Append an Ed25519 entry built by hand, as another implementation might write it."""
    private_key = serialization.load_pem_private_key(private_pem, password=None)
    assert isinstance(private_key, ed25519.Ed25519PrivateKey)
    document = copy.deepcopy(artifact)
    entry = {
        "algorithm": "Ed25519",
        "public_key_ref": "https://example.com/techfacts/key.pem",
        "role": "vendor",
        "signer_identity": "Acme",
        "timestamp": "2026-11-24T12:00:00Z",
        **fields,
    }
    signature = private_key.sign(CryptoSigner.signing_input(document, entry))
    entry["value"] = base64.b64encode(signature).decode("ascii")
    document["meta"]["signatures"] = [*document["meta"]["signatures"], entry]
    return document


@pytest.mark.parametrize("keys", ["vendor_keys", "rsa_keys"])
def test_sign_then_verify(request, keys):
    private_pem, public_pem = request.getfixturevalue(keys)

    signed = _sign(_ARTIFACT, private_pem)
    [result] = CryptoSigner.verify_signatures(signed, [public_pem])

    assert result.status == "valid"
    assert result.key_fingerprint == CryptoSigner.get_key_fingerprint(public_pem)
    assert result.role == "vendor"
    assert result.signer_identity == "Acme"


def test_entry_records_the_key_algorithm_and_fingerprint(vendor_keys, rsa_keys):
    for (private_pem, public_pem), algorithm in ((vendor_keys, "Ed25519"), (rsa_keys, "RSA-4096")):
        entry = _sign(_ARTIFACT, private_pem)["meta"]["signatures"][0]
        fingerprint = CryptoSigner.get_key_fingerprint(public_pem)

        assert entry["algorithm"] == algorithm
        assert entry["public_key_fingerprint"] == fingerprint
        assert entry["public_key_ref"] == f"sha256:{fingerprint}"
        assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", entry["timestamp"])
        assert base64.b64decode(entry["value"], validate=True)


def test_signing_input_names_the_context_and_omits_the_signatures(vendor_keys):
    signed = _sign(_ARTIFACT, vendor_keys[0])
    entry = signed["meta"]["signatures"][0]

    data = CryptoSigner.signing_input(signed, entry)

    assert b'"context":"techfacts-artifact-signature-v1"' in data
    assert b'"signatures"' not in data
    assert b'"value"' not in data


def test_signing_leaves_the_input_unchanged(vendor_keys):
    original = copy.deepcopy(_ARTIFACT)

    _sign(_ARTIFACT, vendor_keys[0])

    assert original == _ARTIFACT


def test_signed_artifact_matches_the_model(vendor_keys):
    signed = _sign(_ARTIFACT, vendor_keys[0])

    artifact = TechFactsArtifact.model_validate(signed)

    assert artifact.meta.signatures[0].role == SignerRole.VENDOR
    assert not hasattr(artifact.meta, "signature")


def test_modified_content_fails(vendor_keys):
    signed = _sign(_ARTIFACT, vendor_keys[0])
    signed["product_identity"]["version"] = "2.0.0"

    assert _statuses(signed, vendor_keys[1]) == ["invalid"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("role", "auditor"),
        ("signer_identity", "Someone Else"),
        ("timestamp", "2030-01-01T00:00:00Z"),
        ("public_key_ref", "https://example.com/key.pem"),
    ],
)
def test_signature_fields_are_signed(vendor_keys, field, value):
    signed = _sign(_ARTIFACT, vendor_keys[0])
    signed["meta"]["signatures"][0][field] = value

    assert _statuses(signed, vendor_keys[1]) == ["invalid"]


def test_member_added_after_signing_breaks_the_signature(vendor_keys):
    signed = _sign(_ARTIFACT, vendor_keys[0])
    signed["meta"]["signatures"][0]["comment"] = "added later"

    assert _statuses(signed, vendor_keys[1]) == ["invalid"]


def test_two_parties_sign_and_verify_independently(vendor_keys, auditor_keys):
    signed = _sign(_ARTIFACT, vendor_keys[0])
    signed = _sign(signed, auditor_keys[0], role="auditor", identity="Audit Firm")

    assert [s["role"] for s in signed["meta"]["signatures"]] == ["vendor", "auditor"]
    assert _statuses(signed, vendor_keys[1], auditor_keys[1]) == ["valid", "valid"]
    assert _statuses(signed, auditor_keys[1]) == ["unverified", "valid"]

    # Removing the vendor signature leaves the auditor signature valid
    del signed["meta"]["signatures"][0]
    assert _statuses(signed, auditor_keys[1]) == ["valid"]


def test_replace_drops_existing_signatures(vendor_keys, auditor_keys):
    signed = _sign(_ARTIFACT, vendor_keys[0])

    resigned = _sign(signed, auditor_keys[0], role="auditor", identity="Audit Firm", replace=True)

    assert [s["role"] for s in resigned["meta"]["signatures"]] == ["auditor"]


def test_unknown_key_leaves_signature_unverified(vendor_keys, auditor_keys):
    signed = _sign(_ARTIFACT, vendor_keys[0])

    [result] = CryptoSigner.verify_signatures(signed, [auditor_keys[1]])

    assert result.status == "unverified"
    assert result.key_fingerprint is None


def test_uppercase_fingerprint_still_selects_its_key(vendor_keys):
    fingerprint = CryptoSigner.get_key_fingerprint(vendor_keys[1])
    signed = _sign_entry(_ARTIFACT, vendor_keys[0], public_key_fingerprint=fingerprint.upper())

    [result] = CryptoSigner.verify_signatures(signed, [vendor_keys[1]])

    assert result.status == "valid"
    assert result.key_fingerprint == fingerprint


def test_entry_without_a_fingerprint_is_tried_against_every_key(
    vendor_keys, auditor_keys, rsa_keys
):
    signed = _sign_entry(_ARTIFACT, vendor_keys[0])

    assert _statuses(signed, rsa_keys[1], auditor_keys[1], vendor_keys[1]) == ["valid"]
    assert _statuses(signed, auditor_keys[1]) == ["unverified"]


def test_reformatted_json_still_verifies(vendor_keys):
    signed = _sign(_ARTIFACT, vendor_keys[0])
    text = json.dumps(dict(reversed(list(signed.items()))), indent=4, ensure_ascii=True)

    assert _statuses(parse_json(text), vendor_keys[1]) == ["valid"]


def test_non_ascii_content_verifies_after_a_file_round_trip(tmp_path, vendor_keys):
    artifact = copy.deepcopy(_ARTIFACT)
    artifact["product_identity"]["vendor"] = (
        "Soci\u00e9t\u00e9 G\u00e9n\u00e9rale \u2013 M\u00fcnchen"
    )
    signed = _sign(artifact, vendor_keys[0], identity="Soci\u00e9t\u00e9 G\u00e9n\u00e9rale")
    path = tmp_path / "artifact.json"
    path.write_text(json.dumps(signed, indent=2, ensure_ascii=False), encoding="utf-8")

    assert _statuses(parse_json(path.read_text(encoding="utf-8")), vendor_keys[1]) == ["valid"]


@pytest.mark.parametrize(
    ("field", "value", "detail"),
    [
        ("value", "not base64!", "Malformed signature"),
        ("algorithm", "ECDSA-P256", "Unsupported algorithm"),
        ("algorithm", "RSA-4096", "matching key is Ed25519"),
    ],
)
def test_malformed_entries_are_invalid(vendor_keys, field, value, detail):
    signed = _sign(_ARTIFACT, vendor_keys[0])
    signed["meta"]["signatures"][0][field] = value

    [result] = CryptoSigner.verify_signatures(signed, [vendor_keys[1]])

    assert result.status == "invalid"
    assert detail in result.detail


_BASE64_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"


def _flip_padding_bit(value):
    """Set an unused bit in the last base64 digit; decoders ignore it."""
    assert value.endswith("==")
    digit = _BASE64_ALPHABET.index(value[-3])
    return value[:-3] + _BASE64_ALPHABET[digit ^ 1] + "=="


@pytest.mark.parametrize(
    ("rewrite", "detail"),
    [
        (_flip_padding_bit, "not canonical base64"),
        (lambda value: value.rstrip("="), "Malformed signature"),
        (lambda value: value[:40] + "\n" + value[40:], "Malformed signature"),
        (lambda value: 12345, "value is not a string"),
    ],
)
def test_signature_value_must_be_canonical_base64(vendor_keys, rewrite, detail):
    signed = _sign(_ARTIFACT, vendor_keys[0])
    entry = signed["meta"]["signatures"][0]
    entry["value"] = rewrite(entry["value"])

    [result] = CryptoSigner.verify_signatures(signed, [vendor_keys[1]])

    assert result.status == "invalid"
    assert detail in result.detail


def test_entries_that_name_no_supplied_key_stay_unverified(vendor_keys):
    # Another signer's entry in an algorithm this version does not support,
    # an entry without a fingerprint whose value is broken, and junk
    signed = _sign(_ARTIFACT, vendor_keys[0])
    broken = _sign_entry(_ARTIFACT, vendor_keys[0])["meta"]["signatures"][0]
    broken["value"] = "not base64!"
    signed["meta"]["signatures"] += [
        {
            "algorithm": "ML-DSA-65",
            "value": "AAAA",
            "public_key_ref": "https://lab.example/key.pem",
            "role": "auditor",
            "signer_identity": "Lab",
            "timestamp": "2026-11-24T12:00:00Z",
        },
        broken,
        "not an entry",
    ]

    results = CryptoSigner.verify_signatures(signed, [vendor_keys[1]])

    assert [r.status for r in results] == ["valid", "unverified", "unverified", "unverified"]
    assert "Unsupported algorithm" in results[1].detail
    assert "Malformed signature" in results[2].detail
    assert results[3].detail == "Signature entry is not an object"


def test_write_new_file_without_hard_links(tmp_path, monkeypatch):
    def no_hard_links(source, target):
        raise PermissionError("hard links are not supported here")

    monkeypatch.setattr("techfacts.crypto.signer.os.link", no_hard_links)
    path = tmp_path / "private.pem"

    _write_new_file(path, b"first", 0o600)
    with pytest.raises(FileExistsError):
        _write_new_file(path, b"second", 0o600)

    assert path.read_bytes() == b"first"
    assert [p.name for p in tmp_path.iterdir()] == ["private.pem"]
    if os.name == "posix":
        assert stat.S_IMODE(path.stat().st_mode) == 0o600


def test_unsupported_keys_are_rejected():
    rsa_2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    p256 = ec.generate_private_key(ec.SECP256R1())

    for key in (rsa_2048, p256):
        pem = key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
        with pytest.raises(SignatureError):
            _sign(_ARTIFACT, pem)


def test_unknown_role_is_rejected(vendor_keys):
    with pytest.raises(SignatureError, match="Unknown signer role"):
        _sign(_ARTIFACT, vendor_keys[0], role="notary")


def test_timestamp_is_recorded_in_utc(vendor_keys):
    signed_at = datetime(2026, 11, 24, 15, 30, tzinfo=UTC)

    entry = _sign(_ARTIFACT, vendor_keys[0], timestamp=signed_at)["meta"]["signatures"][0]

    assert entry["timestamp"] == "2026-11-24T15:30:00Z"


def test_ensure_keypair_creates_a_private_key_only_the_owner_can_read(tmp_path):
    private_path = tmp_path / "keys" / "ed25519-private.pem"
    public_path = tmp_path / "keys" / "ed25519-public.pem"

    assert CryptoSigner.ensure_keypair(private_path, public_path) is True

    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
    assert CryptoSigner.key_algorithm(private_path.read_bytes()) == "Ed25519"
    assert CryptoSigner.get_key_fingerprint(public_path.read_bytes()) == (
        CryptoSigner.get_key_fingerprint(private_path.read_bytes(), is_private=True)
    )


def test_ensure_keypair_reuses_an_existing_key(tmp_path):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    CryptoSigner.ensure_keypair(private_path, public_path)
    original = private_path.read_bytes()
    public_path.unlink()

    assert CryptoSigner.ensure_keypair(private_path, public_path) is False

    assert private_path.read_bytes() == original
    assert CryptoSigner.get_key_fingerprint(public_path.read_bytes()) == (
        CryptoSigner.get_key_fingerprint(original, is_private=True)
    )


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_ensure_keypair_restricts_a_readable_private_key(tmp_path):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    CryptoSigner.ensure_keypair(private_path, public_path)
    private_path.chmod(0o644)

    assert CryptoSigner.ensure_keypair(private_path, public_path) is False

    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600


@pytest.mark.parametrize("stale_public_key", [False, True])
def test_ensure_keypair_reuses_a_key_another_process_wrote_first(
    tmp_path, monkeypatch, vendor_keys, stale_public_key
):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    if stale_public_key:
        # Left over from an older pair; the winner has not replaced it yet
        public_path.write_bytes(CryptoSigner.generate_keypair("Ed25519")[1])

    def lose_the_race(path, data, mode):
        path.write_bytes(vendor_keys[0])
        path.chmod(0o600)
        raise FileExistsError(path)

    monkeypatch.setattr("techfacts.crypto.signer._write_new_file", lose_the_race)

    assert CryptoSigner.ensure_keypair(private_path, public_path) is False

    assert private_path.read_bytes() == vendor_keys[0]
    assert public_path.read_bytes() == vendor_keys[1]


def test_ensure_keypair_rejects_a_public_key_from_another_pair(tmp_path):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    CryptoSigner.ensure_keypair(private_path, public_path)
    public_path.write_bytes(CryptoSigner.generate_keypair("Ed25519")[1])

    with pytest.raises(SignatureError, match="does not match"):
        CryptoSigner.ensure_keypair(private_path, public_path)


def test_generate_keypair_never_overwrites_a_private_key(tmp_path):
    CryptoSigner.generate_keypair("Ed25519", output_dir=tmp_path)
    original = (tmp_path / "private_key.pem").read_bytes()

    with pytest.raises(SignatureError, match="Refusing to overwrite"):
        CryptoSigner.generate_keypair("Ed25519", output_dir=tmp_path)

    assert (tmp_path / "private_key.pem").read_bytes() == original
    assert stat.S_IMODE((tmp_path / "private_key.pem").stat().st_mode) == 0o600


def _forbid_chmod_by_path(monkeypatch):
    """Fail on os.chmod: a path can name a link swapped in after the write."""

    def chmod_by_path(*args, **kwargs):
        raise AssertionError(f"os.chmod called on {args[0]}")

    monkeypatch.setattr("techfacts.crypto.signer.os.chmod", chmod_by_path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_new_key_files_get_their_modes_on_the_open_file(tmp_path, monkeypatch):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    _forbid_chmod_by_path(monkeypatch)

    assert CryptoSigner.ensure_keypair(private_path, public_path) is True

    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600
    assert stat.S_IMODE(public_path.stat().st_mode) == 0o644


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
def test_a_readable_private_key_is_restricted_on_the_open_file(tmp_path, monkeypatch):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    CryptoSigner.ensure_keypair(private_path, public_path)
    private_path.chmod(0o644)
    _forbid_chmod_by_path(monkeypatch)

    assert CryptoSigner.ensure_keypair(private_path, public_path) is False

    assert stat.S_IMODE(private_path.stat().st_mode) == 0o600


@pytest.mark.skipif(os.name != "posix", reason="POSIX symbolic links")
@pytest.mark.parametrize("target_exists", [True, False], ids=["planted-key", "dangling"])
def test_ensure_keypair_refuses_a_private_key_that_is_a_symbolic_link(
    tmp_path, vendor_keys, target_exists
):
    planted = tmp_path / "planted.pem"
    if target_exists:
        planted.write_bytes(vendor_keys[0])
        planted.chmod(0o600)
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir()
    private_path = keys_dir / "private.pem"
    private_path.symlink_to(planted)
    public_path = keys_dir / "public.pem"

    with pytest.raises(SignatureError, match="symbolic link"):
        CryptoSigner.ensure_keypair(private_path, public_path)

    assert not public_path.exists()
    assert planted.exists() is target_exists


@pytest.mark.skipif(os.name != "posix", reason="POSIX file owners")
def test_ensure_keypair_refuses_a_private_key_another_user_owns(tmp_path, monkeypatch):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"
    CryptoSigner.ensure_keypair(private_path, public_path)
    owner = private_path.stat().st_uid
    monkeypatch.setattr("techfacts.crypto.signer.os.geteuid", lambda: owner + 1)

    with pytest.raises(SignatureError, match="another user"):
        CryptoSigner.ensure_keypair(private_path, public_path)


def test_ensure_keypair_refuses_a_private_key_path_that_is_not_a_file(tmp_path):
    private_path = tmp_path / "private.pem"
    private_path.mkdir()

    with pytest.raises(SignatureError, match="not a regular file"):
        CryptoSigner.ensure_keypair(private_path, tmp_path / "public.pem")


def test_ensure_private_key_returns_the_key_it_checked(tmp_path):
    private_path = tmp_path / "private.pem"
    public_path = tmp_path / "public.pem"

    created_pem, created = CryptoSigner.ensure_private_key(private_path, public_path)
    reused_pem, reused = CryptoSigner.ensure_private_key(private_path, public_path)

    assert (created, reused) == (True, False)
    assert created_pem == reused_pem == private_path.read_bytes()


class _Hung(BaseException):
    """Raised when a read blocks; no handler for Exception swallows it."""


@contextlib.contextmanager
def fails_if_blocked(seconds=5):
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


def fake_key_owner(monkeypatch, owner, user=1000):
    """Make every opened file look owned by ``owner`` and this process run as ``user``."""
    real_fstat = os.fstat

    def fstat(fd):
        fields = list(real_fstat(fd)[:10])
        fields[4] = owner  # st_uid
        return os.stat_result(fields)

    monkeypatch.setattr("techfacts.crypto.signer.os.fstat", fstat)
    monkeypatch.setattr("techfacts.crypto.signer.os.geteuid", lambda: user, raising=False)


def _key_file(tmp_path, pem, mode=0o600):
    path = tmp_path / "explicit-private.pem"
    path.write_bytes(pem)
    path.chmod(mode)
    return path


def test_read_private_key_returns_the_key_file(tmp_path, vendor_keys):
    key = CryptoSigner.read_private_key(_key_file(tmp_path, vendor_keys[0]))

    assert key.pem == vendor_keys[0]
    assert key.readable_by_others is False


@pytest.mark.skipif(os.name != "posix", reason="POSIX symbolic links")
def test_read_private_key_follows_a_symbolic_link(tmp_path, vendor_keys):
    # Kubernetes secret volumes present each key as a link into a data directory
    target = _key_file(tmp_path, vendor_keys[0])
    link = tmp_path / "mounted.pem"
    link.symlink_to(target)

    assert CryptoSigner.read_private_key(link).pem == vendor_keys[0]


@pytest.mark.skipif(os.name != "posix", reason="POSIX file owners")
@pytest.mark.parametrize(
    ("owner", "accepted"), [(1000, True), (0, True), (4242, False)], ids=["own", "root", "other"]
)
def test_read_private_key_refuses_a_key_another_user_owns(
    tmp_path, monkeypatch, vendor_keys, owner, accepted
):
    path = _key_file(tmp_path, vendor_keys[0])
    fake_key_owner(monkeypatch, owner)

    if accepted:
        assert CryptoSigner.read_private_key(path).pem == vendor_keys[0]
    else:
        with pytest.raises(SignatureError, match="another user owns it"):
            CryptoSigner.read_private_key(path)


@pytest.mark.skipif(os.name != "posix", reason="POSIX file modes")
@pytest.mark.parametrize("mode", [0o644, 0o444, 0o400])
def test_read_private_key_reports_the_mode_and_never_changes_it(
    tmp_path, monkeypatch, vendor_keys, mode
):
    path = _key_file(tmp_path, vendor_keys[0], mode)

    def refuse(*args, **kwargs):
        # A key on a read-only secret mount cannot change mode
        raise AssertionError("changed the mode of an explicit key")

    monkeypatch.setattr("techfacts.crypto.signer.os.chmod", refuse)
    monkeypatch.setattr("techfacts.crypto.signer.os.fchmod", refuse)

    key = CryptoSigner.read_private_key(path)

    assert key.pem == vendor_keys[0]
    assert key.readable_by_others is bool(mode & 0o077)
    assert stat.S_IMODE(path.stat().st_mode) == mode


@pytest.mark.skipif(os.name != "posix", reason="POSIX directories and FIFOs")
@pytest.mark.parametrize("kind", ["directory", "fifo"])
def test_read_private_key_refuses_a_path_that_is_not_a_file(tmp_path, kind):
    path = tmp_path / "private.pem"
    if kind == "directory":
        path.mkdir()
    else:
        os.mkfifo(path)

    with fails_if_blocked(), pytest.raises(SignatureError, match="not a regular file"):
        CryptoSigner.read_private_key(path)
