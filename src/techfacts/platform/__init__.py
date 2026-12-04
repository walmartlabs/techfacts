# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Platform detection and OS-specific validation implementations."""

from techfacts.platform.detector import (
    PlatformChecker,
    PlatformInfo,
    PlatformType,
    get_platform_checker,
    is_supported_platform,
)

__all__ = [
    "PlatformChecker",
    "PlatformInfo",
    "PlatformType",
    "get_platform_checker",
    "is_supported_platform",
]
