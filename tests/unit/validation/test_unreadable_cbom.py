# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""A CBOM the parser cannot read is not a CBOM with nothing wrong in it.

CbomParser returns no findings for a file it cannot open or parse. The
crypto checkers used to read that as "no weak ciphers" and "no expiring
certificates" and pass TF-CRYPTO-001 and TF-CRYPTO-003, and CR3.1 gave
SL 4 credit for the same empty list.
"""

import json

import pytest

from techfacts.baselines.registry import BaselineRegistry
from techfacts.parsers.cbom_parser import CbomParser
from techfacts.validation import SystemInventory
from techfacts.validation.checkers.crypto_assurance import (
    CertificateExpirationChecker,
    MinimumKeySizesChecker,
    NoWeakCiphersChecker,
    QuantumSafeCryptographyChecker,
    SecureKeyStorageChecker,
)
from techfacts.validation.checkers.iec62443_sl import _cbom_quantum_safe, _cbom_weak_ciphers
from techfacts.validation.engine import CheckResult

_CHECKERS = [
    ("TF-CRYPTO-001", NoWeakCiphersChecker, CheckResult.MANUAL),
    ("TF-CRYPTO-002", MinimumKeySizesChecker, CheckResult.MANUAL),
    ("TF-CRYPTO-003", CertificateExpirationChecker, CheckResult.MANUAL),
    ("TF-CRYPTO-004", QuantumSafeCryptographyChecker, CheckResult.INFO),
    ("TF-CRYPTO-005", SecureKeyStorageChecker, CheckResult.MANUAL),
]


@pytest.fixture(params=["missing", "not_json", "list", "binary"])
def unreadable(request, tmp_path):
    path = tmp_path / "cbom.json"
    if request.param == "not_json":
        path.write_text("{components: [", encoding="utf-8")
    elif request.param == "list":
        path.write_text(json.dumps([{"name": "AES"}]), encoding="utf-8")
    elif request.param == "binary":
        path.write_bytes(b"\xff\xfe\x00garbage")
    return str(path)


@pytest.mark.parametrize(("control_id", "checker_class", "status"), _CHECKERS)
def test_crypto_checker_does_not_pass_an_unreadable_cbom(
    unreadable, control_id, checker_class, status
):
    control = BaselineRegistry().get_baseline("TF_CRYPTO_ASSURANCE_V1").get_control(control_id)
    inventory = SystemInventory(cbom_ref=unreadable, bom_types=["CBOM"])

    result = checker_class(control).check(inventory)

    assert result.status == status
    assert result.message.startswith("Cannot read the CBOM: the file ")
    # The file name only: results reach the published label
    assert result.details["cbom_ref"] == "cbom.json"


def test_readable_cbom_without_weak_ciphers_still_passes(tmp_path):
    path = tmp_path / "cbom.json"
    path.write_text(
        json.dumps({"bomFormat": "CycloneDX", "components": [{"name": "AES-256-GCM"}]}),
        encoding="utf-8",
    )
    control = BaselineRegistry().get_baseline("TF_CRYPTO_ASSURANCE_V1").get_control("TF-CRYPTO-001")

    result = NoWeakCiphersChecker(control).check(SystemInventory(cbom_ref=str(path)))

    assert CbomParser.read_problem(str(path)) is None
    assert result.status == CheckResult.PASS


def test_sl_checkers_treat_an_unreadable_cbom_as_no_cbom(unreadable):
    inventory = SystemInventory(cbom_ref=unreadable, bom_types=["CBOM"])

    assert _cbom_weak_ciphers(inventory) is None
    assert _cbom_quantum_safe(inventory) is False
