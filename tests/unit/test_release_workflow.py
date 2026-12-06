# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The release workflow publishes and signs the files the build produced.

Code that runs in the build job between the build and the upload of dist/ could
change the files. The build job installs only hash-pinned tools and uploads dist/
before any other step runs. The jobs that publish and sign check each file
against the digests the build job recorded. The SBOM job installs from wheels
only and runs none of the code it installs, and the jobs that take the SBOM
check it against the digest the SBOM job recorded.

Pull requests, pushes to main and manual runs run the same jobs up to the
release job's checks, and only a tag push publishes. The dry run then changes
a copy of the SBOM and fails unless the same digest check refuses it.
"""

import hashlib
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path, PurePosixPath

import pytest
import yaml

_GITHUB = Path(__file__).resolve().parents[2] / ".github"
_TAG_PUSH = "github.event_name == 'push' && github.ref_type == 'tag'"
_NOT_TAG_PUSH = "github.event_name != 'push' || github.ref_type != 'tag'"
_VENV_BIN = "/tmp/techfacts-release/bin/"
_BEFORE_THE_CHECK = ("actions/checkout", "actions/setup-python", "actions/download-artifact")
_TAKE_SBOM = "Add the SBOM to the release files"
_REFUSE_CHANGED_SBOM = "Check that the SBOM digest check refuses a changed SBOM"
_LIST_FILES = "List the files a release would sign and publish"


def _workflow() -> dict:
    return yaml.safe_load((_GITHUB / "workflows" / "release.yml").read_text(encoding="utf-8"))


def _jobs() -> dict:
    return _workflow()["jobs"]


def _triggers() -> dict:
    workflow = _workflow()
    # YAML 1.1 reads the bare key `on` as True
    return workflow.get("on", workflow.get(True))


def _index(steps: list[dict], match) -> int:
    return next(i for i, step in enumerate(steps) if match(step))


def _runs(step: dict) -> str:
    return step.get("run", "")


def _uses(step: dict, action: str) -> bool:
    return step.get("uses", "").startswith(f"{action}@")


def _version_script() -> str:
    step = next(step for step in _jobs()["build"]["steps"] if step.get("id") == "version")
    lines = _runs(step).splitlines()
    assert lines[0] == "python - <<'EOF'"
    assert lines[-1] == "EOF"
    return "\n".join(lines[1:-1])


def test_build_job_installs_only_hash_pinned_tools():
    installs = [
        line
        for step in _jobs()["build"]["steps"]
        for line in _runs(step).splitlines()
        if "pip install" in line
    ]

    assert installs
    for line in installs:
        assert "--require-hashes" in line
        assert "-r .github/release-requirements.txt" in line


def test_build_uses_the_pinned_backend():
    steps = _jobs()["build"]["steps"]

    assert any(_runs(step).strip() == "python -m build --no-isolation" for step in steps)


def test_dist_is_uploaded_straight_after_the_build():
    steps = _jobs()["build"]["steps"]
    build = _index(steps, lambda step: "python -m build" in _runs(step))
    upload = _index(
        steps,
        lambda step: _uses(step, "actions/upload-artifact") and step["with"]["name"] == "dist",
    )

    # Only the step that records the digests runs in between
    assert [step.get("id") for step in steps[build + 1 : upload]] == ["digests"]


def test_build_job_runs_nothing_it_built():
    commands = "\n".join(_runs(step) for step in _jobs()["build"]["steps"])

    assert "dist/*.whl" not in commands
    assert "tf-baselines" not in commands


@pytest.mark.parametrize(
    ("ref_type", "tag", "passes"),
    [
        ("tag", "v1.0.0-rc1", True),
        ("tag", "v1.0.0", False),
        # A pull request's ref name, such as 12/merge, is not a version
        ("branch", "12/merge", True),
    ],
)
def test_version_step_checks_the_tag_only_on_a_tag(tmp_path, ref_type, tag, passes):
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "techfacts-1.0.0rc1-py3-none-any.whl").write_bytes(b"")
    output = tmp_path / "github_output"
    output.touch()

    result = subprocess.run(
        [sys.executable, "-I", "-c", _version_script()],
        cwd=tmp_path,
        env={"TAG": tag, "REF_TYPE": ref_type, "GITHUB_OUTPUT": str(output)},
        capture_output=True,
        text=True,
        check=False,
    )

    if passes:
        assert result.returncode == 0, result.stderr
        assert output.read_text() == "version=1.0.0rc1\nprerelease=true\n"
    else:
        assert result.returncode != 0
        assert "does not match package version 1.0.0rc1" in result.stderr


def test_sbom_job_runs_no_installed_code():
    lines = [line.strip() for step in _jobs()["sbom"]["steps"] for line in _runs(step).splitlines()]
    installs = [line for line in lines if "pip" in line and " install " in line]

    assert installs
    # pip builds nothing from source, so no package code runs while it installs
    for line in installs:
        assert "--only-binary :all:" in line
    # and no step runs what pip installed
    assert [line for line in lines if line.startswith(_VENV_BIN)] == []


def test_sbom_job_creates_the_sbom_directory_before_the_scan():
    # sbom-action writes output-file but does not create its directory
    steps = _jobs()["sbom"]["steps"]
    scan = _index(steps, lambda step: _uses(step, "anchore/sbom-action"))
    directory = PurePosixPath(steps[scan]["with"]["output-file"]).parent
    commands = [line.strip() for step in steps[:scan] for line in _runs(step).splitlines()]

    assert f"mkdir {directory}" in commands


def test_sbom_action_runs_the_same_steps_on_a_pull_request_and_a_tag():
    # On a tag push sbom-action looks for a release to attach SBOMs to, a path
    # no pull request run takes. The github-release job signs and attaches it.
    scan = next(step for step in _jobs()["sbom"]["steps"] if _uses(step, "anchore/sbom-action"))

    assert scan["with"]["upload-artifact"] is False
    assert scan["with"]["upload-release-assets"] is False


def test_publishing_waits_for_the_smoke_test():
    jobs = _jobs()
    commands = [
        line.strip() for step in jobs["smoke-test"]["steps"] for line in _runs(step).splitlines()
    ]

    assert f"{_VENV_BIN}tf-baselines --help" in commands
    assert {"sbom", "smoke-test"} <= set(jobs["pypi"]["needs"])


def test_jobs_check_the_build_digests_before_they_use_dist():
    checked = set()
    for name, job in _jobs().items():
        steps = job["steps"]
        downloads = [i for i, step in enumerate(steps) if _uses(step, "actions/download-artifact")]
        if not downloads:
            continue
        check = _index(steps, lambda step: "sha256sum --check --strict" in _runs(step))

        # Only checkout, Python setup and the downloads come before the check
        assert max(downloads) < check, name
        for step in steps[:check]:
            assert any(_uses(step, action) for action in _BEFORE_THE_CHECK), name
        # and only the build's artifact goes to dist/
        for i in downloads:
            artifact = steps[i]["with"]
            assert (artifact["name"] == "dist") == (artifact["path"].rstrip("/") == "dist"), name
        assert steps[check]["env"]["SHA256SUMS"] == "${{ needs.build.outputs.sha256sums }}"
        # bash -e, the shell a step runs in, ignores a failed command before &&
        assert "&&" not in _runs(steps[check])
        checked.add(name)

    assert checked == {"sbom", "smoke-test", "pypi", "github-release", "release-check"}


def test_release_takes_only_the_sbom_file_from_the_sbom_job():
    # The sbom job installs packages that no digest covers, so its artifact
    # could carry a file named like the real wheel
    jobs = _jobs()
    sbom = "techfacts-${{ needs.build.outputs.version }}.cdx.json"
    upload = next(step for step in jobs["sbom"]["steps"] if _uses(step, "actions/upload-artifact"))
    steps = jobs["github-release"]["steps"]
    take = _index(steps, lambda step: step.get("name") == "Add the SBOM to the release files")
    sign = _index(steps, lambda step: _uses(step, "sigstore/gh-action-sigstore-python"))

    assert upload["with"]["path"] == f"sbom/{sbom}"
    assert steps[take]["env"]["SBOM"] == sbom
    assert 'test "$(ls -A sbom)" = "$SBOM"' in _runs(steps[take])
    assert "&&" not in _runs(steps[take])
    assert take < sign


def _sbom_steps() -> list[tuple[str, dict]]:
    return [
        (name, step)
        for name, job in _jobs().items()
        for step in job["steps"]
        if step.get("name") == "Add the SBOM to the release files"
    ]


def test_sbom_job_records_the_digest_of_the_sbom():
    job = _jobs()["sbom"]
    steps = job["steps"]
    record = _index(steps, lambda step: step.get("id") == "sbom-digest")
    scan = _index(steps, lambda step: _uses(step, "anchore/sbom-action"))
    sbom = PurePosixPath(steps[scan]["with"]["output-file"])

    assert job["outputs"]["sha256"] == "${{ steps.sbom-digest.outputs.sha256 }}"
    assert scan < record
    assert steps[record]["env"]["SBOM"] == sbom.name
    assert f'digest="$(sha256sum -- "{sbom.parent}/$SBOM")"' in _runs(steps[record])
    assert 'echo "sha256=${digest%% *}" >> "$GITHUB_OUTPUT"' in _runs(steps[record])
    assert "${{" not in _runs(steps[record])


def test_jobs_check_the_sbom_digest_before_they_take_the_sbom():
    # The sbom job's outputs come from the job itself; its artifact could
    # change between the upload and the download
    steps = _sbom_steps()
    jobs = _jobs()

    assert {name for name, _ in steps} == {"github-release", "release-check"}
    for name, step in steps:
        lines = [line.strip() for line in _runs(step).splitlines()]
        check = lines.index('echo "$SBOM_SHA256  sbom/$SBOM" | sha256sum --check --strict')
        move = next(i for i, line in enumerate(lines) if line.startswith("mv "))

        assert "sbom" in jobs[name]["needs"], name
        assert step["env"]["SBOM_SHA256"] == "${{ needs.sbom.outputs.sha256 }}", name
        assert check < move, name
        # bash -e, the shell a step runs in, ignores a failed command before &&
        assert "&&" not in _runs(step), name
        assert "${{" not in _runs(step), name


def _lines(step: dict) -> list[str]:
    return [line.strip() for line in _runs(step).splitlines()]


def _dry_run_sbom_steps() -> tuple[dict, dict]:
    """The dry run's step that takes the SBOM and the step that changes a copy."""
    steps = _jobs()["release-check"]["steps"]
    take = next(step for step in steps if step.get("name") == _TAKE_SBOM)
    refuse = next(step for step in steps if step.get("name") == _REFUSE_CHANGED_SBOM)
    return take, refuse


def test_the_dry_run_checks_a_changed_sbom_right_after_taking_the_sbom():
    # A check that accepts any file would pass every dry run; the release
    # job's steps up to signing stay identical to the dry run's
    steps = _jobs()["release-check"]["steps"]
    take = _index(steps, lambda step: step.get("name") == _TAKE_SBOM)
    refuse = _index(steps, lambda step: step.get("name") == _REFUSE_CHANGED_SBOM)
    listing = _index(steps, lambda step: step.get("name") == _LIST_FILES)

    assert take + 1 == refuse < listing
    assert steps[refuse]["env"] == steps[take]["env"]
    assert "${{" not in _runs(steps[refuse])
    # bash -e, the shell a step runs in, ignores a failed command before &&
    assert "&&" not in _runs(steps[refuse])


def test_the_changed_sbom_step_changes_a_copy_and_runs_the_take_steps_check():
    take, refuse = _dry_run_sbom_steps()
    check = next(line for line in _lines(take) if "sha256sum --check" in line)
    lines = _lines(refuse)
    copy = next(i for i, line in enumerate(lines) if line.startswith('cp "dist/$SBOM" '))
    target = lines[copy].removeprefix('cp "dist/$SBOM" ')

    # The copy goes to a scratch directory as sbom/$SBOM, the path the take
    # step's check line reads
    assert re.fullmatch(r'"\$RUNNER_TEMP/[^"]+/sbom/\$SBOM"', target)
    scratch = target.removesuffix('/sbom/$SBOM"') + '"'
    change = next(i for i, line in enumerate(lines) if line.endswith(f" >> {target}"))
    branch = lines.index(f"if {check}; then")

    # and changes before the same check line runs on it
    assert copy < change < branch
    assert lines.index(f"cd {scratch}") < branch


def test_the_changed_sbom_step_fails_when_the_check_accepts_the_copy():
    take, refuse = _dry_run_sbom_steps()
    check = next(line for line in _lines(take) if "sha256sum --check" in line)
    lines = _lines(refuse)
    branch = lines.index(f"if {check}; then")

    assert lines[branch + 1].startswith('echo "::error::')
    assert lines[branch + 2 : branch + 4] == ["exit 1", "fi"]


def _gnu_sha256sum() -> str | None:
    # The runner has GNU coreutils; the macOS sha256sum has no --check option
    found = shutil.which("sha256sum")
    if found is None:
        return None
    result = subprocess.run(
        [found, "--check", "--strict"],
        input=f"{hashlib.sha256(b'').hexdigest()}  /dev/null\n",
        capture_output=True,
        text=True,
        check=False,
    )
    return str(Path(found).parent) if result.returncode == 0 else None


def _require_gnu_sha256sum() -> str:
    """The directory of GNU sha256sum, for the tests that run the step scripts.

    macOS has no GNU sha256sum unless one is installed, so the tests skip
    there. The Linux runner has GNU coreutils, so there a missing sha256sum
    fails the tests instead of letting every CI run skip them.
    """
    found = _gnu_sha256sum()
    if found is not None:
        return found
    if sys.platform == "linux" and os.environ.get("GITHUB_ACTIONS") == "true":
        pytest.fail("no GNU sha256sum on the Linux runner to run the SBOM step scripts with")
    pytest.skip("needs GNU sha256sum, as on the runner")


@pytest.mark.parametrize(
    ("platform", "github_actions", "expected"),
    [
        ("linux", "true", pytest.fail.Exception),
        ("linux", None, pytest.skip.Exception),
        ("darwin", "true", pytest.skip.Exception),
    ],
    ids=["linux-runner", "linux-elsewhere", "macos-runner"],
)
def test_a_missing_gnu_sha256sum_fails_the_step_script_tests_only_on_the_linux_runner(
    monkeypatch, platform, github_actions, expected
):
    monkeypatch.setattr(sys.modules[__name__], "_gnu_sha256sum", lambda: None)
    monkeypatch.setattr(sys, "platform", platform)
    if github_actions is None:
        monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    else:
        monkeypatch.setenv("GITHUB_ACTIONS", github_actions)

    # Catch both outcomes: a skip that escaped would skip this test as well
    with pytest.raises((pytest.fail.Exception, pytest.skip.Exception)) as outcome:
        _require_gnu_sha256sum()

    assert outcome.type is expected


def test_sbom_digest_check_refuses_a_changed_sbom(tmp_path):
    gnu_sha256sum = _require_gnu_sha256sum()
    record = next(step for step in _jobs()["sbom"]["steps"] if step.get("id") == "sbom-digest")
    _, take = _sbom_steps()[0]
    sbom = "techfacts-1.0.0.cdx.json"
    (tmp_path / "sbom").mkdir()
    (tmp_path / "dist").mkdir()
    (tmp_path / "sbom" / sbom).write_text('{"bomFormat": "CycloneDX"}\n')
    output = tmp_path / "github_output"
    output.touch()

    def run(script: str, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", "-e", "-c", script],
            cwd=tmp_path,
            env={"PATH": f"{gnu_sha256sum}:/usr/bin:/bin", "SBOM": sbom, **env},
            capture_output=True,
            text=True,
            check=False,
        )

    recorded = run(_runs(record), GITHUB_OUTPUT=str(output))
    assert recorded.returncode == 0, recorded.stderr
    digest = output.read_text().removeprefix("sha256=").strip()
    assert re.fullmatch(r"[0-9a-f]{64}", digest)

    (tmp_path / "sbom" / sbom).write_text('{"bomFormat": "changed"}\n')
    refused = run(_runs(take), SBOM_SHA256=digest)
    assert refused.returncode != 0
    assert not (tmp_path / "dist" / sbom).exists()

    (tmp_path / "sbom" / sbom).write_text('{"bomFormat": "CycloneDX"}\n')
    taken = run(_runs(take), SBOM_SHA256=digest)
    assert taken.returncode == 0, taken.stderr
    assert (tmp_path / "dist" / sbom).exists()


def test_the_changed_sbom_step_fails_if_sha256sum_accepts_any_file(tmp_path):
    gnu_sha256sum = _require_gnu_sha256sum()
    record = next(step for step in _jobs()["sbom"]["steps"] if step.get("id") == "sbom-digest")
    take, refuse = _dry_run_sbom_steps()
    sbom = "techfacts-1.0.0.cdx.json"
    content = b'{"bomFormat": "CycloneDX"}\n'
    (tmp_path / "sbom").mkdir()
    (tmp_path / "dist").mkdir()
    (tmp_path / "sbom" / sbom).write_bytes(content)
    output = tmp_path / "github_output"
    output.touch()
    # A sha256sum that reads its input and accepts it, whatever it holds
    accepts_anything = tmp_path / "accepts-anything"
    accepts_anything.mkdir()
    (accepts_anything / "sha256sum").write_text("#!/bin/sh\ncat > /dev/null\nexit 0\n")
    (accepts_anything / "sha256sum").chmod(0o755)

    def run(script: str, sha256sum: str, **env: str) -> subprocess.CompletedProcess:
        return subprocess.run(
            ["bash", "-e", "-c", script],
            cwd=tmp_path,
            env={"PATH": f"{sha256sum}:/usr/bin:/bin", "SBOM": sbom, **env},
            capture_output=True,
            text=True,
            check=False,
        )

    recorded = run(_runs(record), gnu_sha256sum, GITHUB_OUTPUT=str(output))
    assert recorded.returncode == 0, recorded.stderr
    digest = output.read_text().removeprefix("sha256=").strip()
    taken = run(_runs(take), gnu_sha256sum, SBOM_SHA256=digest)
    assert taken.returncode == 0, taken.stderr

    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir()
    refused = run(_runs(refuse), gnu_sha256sum, SBOM_SHA256=digest, RUNNER_TEMP=str(runner_temp))
    # GNU sha256sum refuses the changed copy, so the step passes
    assert refused.returncode == 0, refused.stdout + refused.stderr
    assert f"sbom/{sbom}: FAILED" in refused.stdout.splitlines()
    (copy,) = runner_temp.rglob(sbom)
    assert copy.parent.name == "sbom"
    assert copy.read_bytes()[: len(content)] == content
    assert len(copy.read_bytes()) == len(content) + 1
    # and the file in dist/ stays as the sbom job wrote it
    assert (tmp_path / "dist" / sbom).read_bytes() == content

    runner_temp = tmp_path / "runner-temp-2"
    runner_temp.mkdir()
    accepted = run(
        _runs(refuse), str(accepts_anything), SBOM_SHA256=digest, RUNNER_TEMP=str(runner_temp)
    )
    assert accepted.returncode != 0
    assert "::error::" in accepted.stdout


def test_only_a_tag_push_publishes():
    triggers = _triggers()
    jobs = _jobs()

    assert triggers["push"] == {"branches": ["main"], "tags": ["v*"]}
    assert triggers["pull_request"] == {"branches": ["main"]}
    assert "workflow_dispatch" in triggers
    assert jobs["pypi"]["if"] == _TAG_PUSH
    assert jobs["github-release"]["if"] == _TAG_PUSH
    assert jobs["release-check"]["if"] == _NOT_TAG_PUSH


def test_other_runs_check_the_release_files_as_a_release_would():
    jobs = _jobs()
    release = jobs["github-release"]["steps"]
    sign = _index(release, lambda step: _uses(step, "sigstore/gh-action-sigstore-python"))

    # The same downloads, digest check and SBOM step, in the same order
    assert jobs["release-check"]["steps"][:sign] == release[:sign]
    assert {"build", "sbom", "smoke-test"} <= set(jobs["release-check"]["needs"])
    # with the workflow's read-only token
    assert "permissions" not in jobs["release-check"]


def test_release_requirements_pin_every_package_with_a_hash():
    text = (_GITHUB / "release-requirements.txt").read_text(encoding="utf-8")
    # An entry starts at a line without indentation; its hashes follow, indented
    entries = [entry for entry in re.split(r"\n(?=\S)", text) if not entry.startswith("#")]
    names = set()

    for entry in entries:
        requirement = entry.split()[0]
        assert re.fullmatch(r"[A-Za-z0-9._-]+==[A-Za-z0-9.+!]+", requirement), requirement
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", entry), requirement
        names.add(requirement.split("==")[0].lower())

    assert {"pip", "build", "setuptools", "wheel"} <= names


def test_dependabot_regenerates_the_release_requirements_with_uv():
    config = yaml.safe_load((_GITHUB / "dependabot.yml").read_text(encoding="utf-8"))
    entry = next(update for update in config["updates"] if update["directory"] == "/.github")
    header = (_GITHUB / "release-requirements.txt").read_text(encoding="utf-8").splitlines()[:2]

    # The pip ecosystem would rewrite the file with pip-compile. The uv ecosystem
    # reruns uv pip compile with the hashes and the Python version in the header.
    assert entry["package-ecosystem"] == "uv"
    assert header[0] == "# This file was autogenerated by uv via the following command:"
    assert "--generate-hashes" in header[1]
    assert "--python-version 3.13" in header[1]
