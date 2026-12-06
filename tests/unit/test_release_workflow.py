# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The release workflow publishes and signs the files the build produced.

Code that runs in the build job between the build and the upload of dist/ could
change the files. The build job installs only hash-pinned tools and uploads dist/
before any other step runs. The jobs that publish and sign check each file
against the digests the build job recorded.
"""

import re
from pathlib import Path

import yaml

_GITHUB = Path(__file__).resolve().parents[2] / ".github"


def _jobs() -> dict:
    workflow = yaml.safe_load((_GITHUB / "workflows" / "release.yml").read_text(encoding="utf-8"))
    return workflow["jobs"]


def _index(steps: list[dict], match) -> int:
    return next(i for i, step in enumerate(steps) if match(step))


def _runs(step: dict) -> str:
    return step.get("run", "")


def _uses(step: dict, action: str) -> bool:
    return step.get("uses", "").startswith(f"{action}@")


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


def test_publishing_waits_for_the_wheel_smoke_test():
    jobs = _jobs()

    assert "tf-baselines --help" in "\n".join(_runs(step) for step in jobs["sbom"]["steps"])
    assert "sbom" in jobs["pypi"]["needs"]


def test_publish_and_sign_check_the_build_digests_first():
    jobs = _jobs()
    for job, action in (
        ("pypi", "pypa/gh-action-pypi-publish"),
        ("github-release", "sigstore/gh-action-sigstore-python"),
    ):
        steps = jobs[job]["steps"]
        downloads = [i for i, step in enumerate(steps) if _uses(step, "actions/download-artifact")]
        check = _index(steps, lambda step: "sha256sum --check --strict" in _runs(step))
        publish = _index(steps, lambda step, action=action: _uses(step, action))

        # Every download comes before the check, and only the build's artifact goes to dist/
        assert downloads and max(downloads) < check < publish, job
        for i in downloads:
            artifact = steps[i]["with"]
            assert (artifact["name"] == "dist") == (artifact["path"].rstrip("/") == "dist"), job
        assert steps[check]["env"]["SHA256SUMS"] == "${{ needs.build.outputs.sha256sums }}"
        # bash -e, the shell a step runs in, ignores a failed command before &&
        assert "&&" not in _runs(steps[check])


def test_release_takes_only_the_sbom_file_from_the_sbom_job():
    # The sbom job runs the wheel's dependencies unpinned, so its artifact could
    # carry a file named like the real wheel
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
