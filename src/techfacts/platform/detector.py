# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Platform detection and abstraction for TechFacts validation."""

import platform
import sys
from abc import ABC, abstractmethod
from enum import Enum
from typing import Any

from techfacts.exceptions import PlatformError


class PlatformType(str, Enum):
    """Supported operating system platforms."""

    LINUX = "LINUX"
    WINDOWS = "WINDOWS"
    MACOS = "MACOS"
    UNKNOWN = "UNKNOWN"


class PlatformInfo:
    """Information about the current platform."""

    def __init__(self) -> None:
        self.system = platform.system()
        self.release = platform.release()
        self.version = platform.version()
        self.machine = platform.machine()
        self.python_version = sys.version

    @property
    def platform_type(self) -> PlatformType:
        """Determine the platform type."""
        system_lower = self.system.lower()
        if system_lower == "linux":
            return PlatformType.LINUX
        elif system_lower == "windows":
            return PlatformType.WINDOWS
        elif system_lower == "darwin":
            return PlatformType.MACOS
        else:
            return PlatformType.UNKNOWN

    @property
    def is_linux(self) -> bool:
        """Check if running on Linux."""
        return self.platform_type == PlatformType.LINUX

    @property
    def is_windows(self) -> bool:
        """Check if running on Windows."""
        return self.platform_type == PlatformType.WINDOWS

    @property
    def is_macos(self) -> bool:
        """Check if running on macOS."""
        return self.platform_type == PlatformType.MACOS

    def __repr__(self) -> str:
        return (
            f"<PlatformInfo {self.platform_type.value}: "
            f"{self.system} {self.release} ({self.machine})>"
        )


class PlatformChecker(ABC):
    """
    Abstract base class for platform-specific validation operations.

    Concrete implementations provide OS-specific logic for checking:
    - Network port status
    - File system configurations
    - Service status
    - System configurations
    """

    def __init__(self, platform_info: PlatformInfo) -> None:
        self.platform_info = platform_info

    @abstractmethod
    def check_listening_ports(self) -> list[dict[str, Any]]:
        """
        Get list of listening network ports.

        Returns:
            List of dicts with keys: port, protocol, service, address
        """
        pass

    @abstractmethod
    def check_ssh_config(self, config_path: str | None = None) -> dict[str, str]:
        """
        Parse SSH server configuration.

        Args:
            config_path: Path to SSH config file (optional)

        Returns:
            Dict mapping config directives to their values
        """
        pass

    @abstractmethod
    def check_filesystem_mounts(self) -> list[dict[str, str]]:
        """
        Get list of mounted filesystems and their options.

        Returns:
            List of dicts with keys: mount_point, device, fstype, options
        """
        pass

    @abstractmethod
    def check_kernel_parameter(self, parameter: str) -> str | None:
        """
        Get the value of a kernel/system parameter.

        Args:
            parameter: Parameter name (e.g., net.ipv4.ip_forward)

        Returns:
            Parameter value as string, or None if not found
        """
        pass

    @abstractmethod
    def check_service_status(self, service_name: str) -> dict[str, Any]:
        """
        Check if a service is running.

        Args:
            service_name: Name of the service

        Returns:
            Dict with keys: name, running, enabled
        """
        pass

    @abstractmethod
    def check_command_exists(self, command: str) -> bool:
        """
        Check if a command/binary exists on the system.

        Args:
            command: Command name to check

        Returns:
            True if command exists, False otherwise
        """
        pass

    @abstractmethod
    def check_file_exists(self, file_path: str) -> bool:
        """
        Check if a file exists.

        Args:
            file_path: Path to the file

        Returns:
            True if file exists, False otherwise
        """
        pass


def get_platform_checker() -> PlatformChecker:
    """
    Factory function to get the appropriate platform checker for the current OS.

    Returns:
        Platform-specific checker instance

    Raises:
        PlatformError: If platform is not supported
    """
    platform_info = PlatformInfo()

    if platform_info.is_linux:
        from techfacts.platform.linux_checker import LinuxChecker

        return LinuxChecker(platform_info)
    elif platform_info.is_windows:
        from techfacts.platform.windows_checker import WindowsChecker

        return WindowsChecker(platform_info)
    else:
        raise PlatformError(
            f"Platform '{platform_info.platform_type.value}' is not currently supported. "
            "Supported platforms: Linux, Windows"
        )


def is_supported_platform() -> bool:
    """
    Check if the current platform is supported for validation.

    Returns:
        True if platform is supported, False otherwise
    """
    platform_info = PlatformInfo()
    return platform_info.platform_type in [PlatformType.LINUX, PlatformType.WINDOWS]
