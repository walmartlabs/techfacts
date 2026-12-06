# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""No two workflow jobs share a check name.

A branch ruleset requires status checks by name. When two jobs report the
same name, the rule cannot tell which of them it requires.
"""

from collections import Counter
from pathlib import Path

import yaml

_WORKFLOWS = Path(__file__).resolve().parents[2] / ".github" / "workflows"


def _check_names() -> list[str]:
    names = []
    for path in sorted([*_WORKFLOWS.glob("*.yml"), *_WORKFLOWS.glob("*.yaml")]):
        jobs = yaml.safe_load(path.read_text(encoding="utf-8"))["jobs"]
        names.extend(job.get("name", job_id) for job_id, job in jobs.items())
    return names


def test_the_workflows_define_jobs():
    assert len(_check_names()) >= 3


def test_no_two_jobs_share_a_check_name():
    shared = sorted(name for name, count in Counter(_check_names()).items() if count > 1)

    assert shared == []
