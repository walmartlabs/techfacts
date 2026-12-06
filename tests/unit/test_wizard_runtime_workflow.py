# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""The wizard runtime workflow downloads the Pyodide runtime and compares it.

wizard/vendor_pyodide_runtime.py checks the npm tarball against
wizard/package-lock.json and each wheel against the tarball's
pyodide-lock.json, but the unit tests run those checks on local bytes only.
The workflow runs the script against the npm registry and the CDN, when its
inputs change and every week, and fails if the result differs from the
committed docs/wizard/pyodide/.
"""

import os
import re
import subprocess
from collections.abc import Callable
from pathlib import Path

import pytest
import yaml

_GITHUB = Path(__file__).resolve().parents[2] / ".github"
_WORKFLOW = "wizard-runtime.yml"
_PATHS = [
    "wizard/vendor_pyodide_runtime.py",
    "wizard/package.json",
    "wizard/package-lock.json",
    "docs/wizard/pyodide/**",
    f".github/workflows/{_WORKFLOW}",
]
_LICENSE_COPY = '"$RUNNER_TEMP/LICENSE-CPython.txt"'
_COPY_LICENSE = f"cp docs/wizard/pyodide/LICENSE-CPython.txt {_LICENSE_COPY}"
_VENDOR = f"python -I wizard/vendor_pyodide_runtime.py --cpython-license {_LICENSE_COPY}"
_STATUS = "git status --porcelain --untracked-files=all -- docs/wizard"
_RUNTIME = Path("docs", "wizard", "pyodide")
_MJS = _RUNTIME / "pyodide.mjs"


def _load(name: str) -> dict:
    return yaml.safe_load((_GITHUB / "workflows" / name).read_text(encoding="utf-8"))


def _triggers() -> dict:
    workflow = _load(_WORKFLOW)
    # YAML 1.1 reads the bare key `on` as True
    return workflow.get("on", workflow.get(True))


def _job() -> dict:
    (job,) = _load(_WORKFLOW)["jobs"].values()
    return job


def _runs(step: dict) -> str:
    return step.get("run", "")


def _uses(step: dict, action: str) -> bool:
    return step.get("uses", "").startswith(f"{action}@")


def _index(steps: list[dict], match: Callable[[dict], bool]) -> int:
    return next(i for i, step in enumerate(steps) if match(step))


def _pins(workflow: dict) -> dict[str, set[str]]:
    """The refs each action is pinned to across the workflow's jobs."""
    pins: dict[str, set[str]] = {}
    for job in workflow["jobs"].values():
        for step in job["steps"]:
            if "uses" in step:
                action, _, ref = step["uses"].partition("@")
                pins.setdefault(action, set()).add(ref)
    return pins


def test_changes_to_the_runtime_or_its_inputs_run_the_workflow():
    triggers = _triggers()

    assert triggers["pull_request"] == {"branches": ["main"], "paths": _PATHS}
    assert triggers["push"] == {"branches": ["main"], "paths": _PATHS}


def test_the_workflow_runs_every_week():
    # The registry and the CDN can change what they serve without a commit here
    (schedule,) = _triggers()["schedule"]
    minute, hour, day, month, weekday = schedule["cron"].split()

    assert minute.isdigit() and hour.isdigit()
    assert (day, month) == ("*", "*")
    assert re.fullmatch(r"[0-6]", weekday)


def test_the_workflow_runs_on_demand():
    assert "workflow_dispatch" in _triggers()


def test_the_workflow_token_is_read_only():
    assert _load(_WORKFLOW)["permissions"] == {"contents": "read"}
    assert "permissions" not in _job()


def test_one_ubuntu_job_uses_only_the_actions_ci_pins():
    pins = _pins(_load(_WORKFLOW))
    ci = _pins(_load("ci.yml"))

    assert _job()["runs-on"] == "ubuntu-latest"
    # The runner ships npm, so the job needs no other action
    assert set(pins) == {"actions/checkout", "actions/setup-python"}
    for action, refs in pins.items():
        (ref,) = refs
        assert re.fullmatch(r"[0-9a-f]{40}", ref), action
        assert refs == ci[action], action


def test_checkout_keeps_no_credentials_and_python_is_the_ci_version():
    steps = _job()["steps"]
    checkout = next(step for step in steps if _uses(step, "actions/checkout"))
    python = next(step for step in steps if _uses(step, "actions/setup-python"))

    assert checkout["with"]["persist-credentials"] is False
    assert python["with"]["python-version"] == "3.13"


def test_the_script_runs_with_the_committed_cpython_license():
    # The runner's Python is not the CPython release Pyodide embeds
    steps = _job()["steps"]
    copy = _index(steps, lambda step: _runs(step).strip() == _COPY_LICENSE)
    vendor = _index(steps, lambda step: _runs(step).strip() == _VENDOR)

    assert copy < vendor


def test_the_workflow_fails_unless_the_download_matches_the_committed_runtime():
    steps = _job()["steps"]
    vendor = _index(steps, lambda step: _runs(step).strip() == _VENDOR)
    compare = _index(steps, lambda step: _STATUS in _runs(step))
    lines = [line.strip() for line in _runs(steps[compare]).splitlines()]
    branch = lines.index(f'if [ -n "$({_STATUS})" ]; then')

    assert vendor < compare
    # It prints the status and a diff stat before it fails
    assert lines.index(_STATUS) < branch
    assert lines.index("git diff --stat -- docs/wizard") < branch
    assert lines[branch + 1].startswith('echo "::error::')
    assert lines[branch + 2 : branch + 4] == ["exit 1", "fi"]
    # bash -e, the shell a step runs in, ignores a failed command before &&
    assert "&&" not in _runs(steps[compare])
    assert "${{" not in _runs(steps[compare])


@pytest.mark.parametrize(
    ("change", "passes"),
    [
        (lambda repo: None, True),
        (lambda repo: (repo / "README.md").write_bytes(b"changed\n"), True),
        (lambda repo: (repo / _MJS).write_bytes(b"alert(1);\n"), False),
        (lambda repo: (repo / _MJS).unlink(), False),
        (lambda repo: (repo / _MJS).chmod(0o755), False),
        (lambda repo: (repo / _RUNTIME / "extra.js").write_bytes(b"export {};\n"), False),
    ],
    ids=["unchanged", "changed-outside-docs-wizard", "modified", "deleted", "mode", "untracked"],
)
def test_the_compare_step_fails_on_any_change_under_docs_wizard(tmp_path, change, passes):
    compare = next(step for step in _job()["steps"] if _STATUS in _runs(step))
    # Keep the user's and the system's git configuration, and their hooks, out
    env = {
        "PATH": os.environ["PATH"],
        "HOME": str(tmp_path),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "TechFacts",
        "GIT_AUTHOR_EMAIL": "techfacts@example.com",
        "GIT_COMMITTER_NAME": "TechFacts",
        "GIT_COMMITTER_EMAIL": "techfacts@example.com",
    }
    repo = tmp_path / "repo"
    (repo / _RUNTIME).mkdir(parents=True)
    (repo / _MJS).write_bytes(b"export {};\n")
    (repo / "README.md").write_bytes(b"outside docs/wizard\n")
    for args in (["init", "-q"], ["add", "."], ["commit", "-q", "-m", "runtime"]):
        subprocess.run(["git", *args], cwd=repo, env=env, check=True, capture_output=True)

    change(repo)
    result = subprocess.run(
        ["bash", "-e", "-c", _runs(compare)],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    if passes:
        assert result.returncode == 0, result.stdout + result.stderr
    else:
        assert result.returncode != 0
        assert "::error::" in result.stdout
        # The status names the file before the step fails
        assert f"{_RUNTIME.as_posix()}/" in result.stdout
