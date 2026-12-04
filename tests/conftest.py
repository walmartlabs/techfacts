# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Shared pytest fixtures."""

import pytest

from techfacts.baselines import BaselineRegistry


@pytest.fixture
def baseline_registry():
    """Load the actual baseline registry from registry/core."""
    registry_path = BaselineRegistry.get_bundled_registry_path()
    return BaselineRegistry(registry_path)
