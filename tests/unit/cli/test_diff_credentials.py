# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The diff command keeps registry credentials and URL secrets out of sight.

Covers credentials that only the command line could carry, one credential sent
to two hosts, and URL query secrets copied into the report and the terminal.
"""

import json
from unittest.mock import MagicMock

import pytest
from click.testing import CliRunner

from techfacts.cli import diff as diff_module
from techfacts.cli.diff import diff_cli
from techfacts.models.artifact import TechFactsArtifact
from techfacts.registry import remote

ARTIFACT = {
    "$schema": "https://github.com/walmartlabs/techfacts/blob/main/docs/schemas/v1.0/artifact.json",
    "product_identity": {
        "vendor": "TestCorp",
        "product_name": "TestProduct",
        "version": "1.0.0",
        "model": "TP-1000",
        "release_date": "2024-01-01",
    },
    "vendor_governance": {
        "vendor_name": "TestCorp",
        "contact_email": "security@testcorp.com",
        "sdlc_attestation": True,
    },
    "components": [
        {
            "name": "test-component-1.0.0",
            "type": "APPLICATION",
            "inheritance": ["TF_CORE_V1"],
            "security_profiles": {},
        }
    ],
    "meta": {
        "assurance_level": "SELF_ATTESTED",
        "baseline_standards": ["TF_CORE_V1"],
        "generation_timestamp": "2024-01-01T00:00:00Z",
    },
}

BASELINE = "https://registry.example/v1/base.json?X-Amz-Signature=supersecret"
UPDATED = "https://registry.example/v1/new.json?X-Amz-Signature=supersecret"


@pytest.fixture(autouse=True)
def no_registry_credentials_in_the_environment(monkeypatch):
    monkeypatch.delenv("TECHFACTS_REGISTRY_TOKEN", raising=False)
    monkeypatch.delenv("TECHFACTS_REGISTRY_API_KEY", raising=False)


@pytest.fixture
def downloads(monkeypatch):
    """Replace the registry download and record what each call received."""
    calls: list[dict] = []

    def fake_load_artifact(path, auth_token=None, api_key=None, force_refresh=False):
        calls.append({"path": path, "auth_token": auth_token, "api_key": api_key})
        return TechFactsArtifact(**ARTIFACT)

    monkeypatch.setattr(diff_module, "load_artifact", fake_load_artifact)
    return calls


def _diff(*args, env=None):
    return CliRunner().invoke(diff_cli, ["artifacts", *args], env=env)


def test_credentials_come_from_the_environment(downloads, tmp_path):
    result = _diff(
        BASELINE,
        UPDATED,
        "--format",
        "json",
        "--output",
        str(tmp_path / "report.json"),
        env={"TECHFACTS_REGISTRY_TOKEN": "env-token", "TECHFACTS_REGISTRY_API_KEY": "env-key"},
    )

    assert result.exit_code == 0, result.output
    assert [(call["auth_token"], call["api_key"]) for call in downloads] == [
        ("env-token", "env-key"),
        ("env-token", "env-key"),
    ]
    assert "TECHFACTS_REGISTRY_TOKEN" not in result.stderr


def test_help_names_the_credential_environment_variables():
    result = _diff("--help")

    assert "TECHFACTS_REGISTRY_TOKEN" in result.output
    assert "TECHFACTS_REGISTRY_API_KEY" in result.output
    assert "--api-key=secret" not in result.output


@pytest.mark.parametrize(
    ("option", "variable"),
    [("--auth-token", "TECHFACTS_REGISTRY_TOKEN"), ("--api-key", "TECHFACTS_REGISTRY_API_KEY")],
)
def test_credential_on_the_command_line_draws_a_warning(downloads, tmp_path, option, variable):
    result = _diff(
        BASELINE,
        UPDATED,
        option,
        "on-the-command-line",
        "--format",
        "json",
        "--output",
        str(tmp_path / "report.json"),
    )

    assert result.exit_code == 0, result.output
    assert variable in result.stderr


def test_report_names_remote_artifacts_without_the_url_query(downloads, tmp_path):
    report = tmp_path / "report.json"

    result = _diff(BASELINE, UPDATED, "--format", "json", "--output", str(report))

    assert result.exit_code == 0, result.output
    data = json.loads(report.read_text())
    assert (data["baseline_artifact"], data["updated_artifact"]) == ("base.json", "new.json")
    assert "supersecret" not in report.read_text()
    assert "supersecret" not in result.output


def test_one_credential_is_not_sent_to_two_origins(downloads):
    result = _diff(
        "https://registry.example/base.json",
        "https://other.example/new.json",
        env={"TECHFACTS_REGISTRY_TOKEN": "env-token"},
    )

    assert result.exit_code == 1
    assert "two origins" in result.output
    assert downloads == []


def test_two_origins_without_credentials_are_allowed(downloads, tmp_path):
    result = _diff(
        "https://registry.example/base.json",
        "https://other.example/new.json",
        "--format",
        "json",
        "--output",
        str(tmp_path / "report.json"),
    )

    assert result.exit_code == 0, result.output
    assert len(downloads) == 2


def test_credentials_over_http_are_refused_before_any_request(monkeypatch, tmp_path):
    monkeypatch.setenv("HOME", str(tmp_path))
    opened = MagicMock()
    monkeypatch.setattr(remote, "urlopen", opened)

    result = _diff(
        "http://registry.example/base.json",
        "http://registry.example/new.json",
        env={"TECHFACTS_REGISTRY_TOKEN": "env-token"},
    )

    assert result.exit_code == 1
    assert "HTTPS" in result.output
    assert "Unexpected error" not in result.output
    opened.assert_not_called()
