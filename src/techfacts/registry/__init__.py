# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""
TechFacts Registry Module.

Provides remote registry support for downloading and caching TechFacts artifacts.
"""

from techfacts.registry.remote import (
    RemoteRegistryClient,
    is_url,
    load_artifact,
)

__all__ = [
    "RemoteRegistryClient",
    "is_url",
    "load_artifact",
]
