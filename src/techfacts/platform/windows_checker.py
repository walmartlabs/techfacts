# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Windows-specific platform validation implementations (stub for future development)."""

from typing import Any

from techfacts.exceptions import PlatformError
from techfacts.platform.detector import PlatformChecker, PlatformInfo


class WindowsChecker(PlatformChecker):
    """
    Windows-specific implementation of platform validation checks.

    NOTE: This is a stub implementation. Windows support is planned for Phase 2.
    Currently raises PlatformError for all operations with helpful messages.
    """

    def __init__(self, platform_info: PlatformInfo) -> None:
        super().__init__(platform_info)

    def _not_implemented_error(self, operation: str) -> PlatformError:
        """Generate a helpful error message for unimplemented operations."""
        return PlatformError(
            f"{operation} is not yet implemented for Windows. "
            "Windows support is planned for Phase 2 development. "
            "Currently, only Linux validation is supported."
        )

    def check_listening_ports(self) -> list[dict[str, Any]]:
        """Stub: Get list of listening network ports."""
        raise self._not_implemented_error("Windows port scanning")

    def check_ssh_config(self, config_path: str | None = None) -> dict[str, str]:
        """Stub: Parse SSH/RDP configuration."""
        raise self._not_implemented_error("Windows SSH/RDP config parsing")

    def check_filesystem_mounts(self) -> list[dict[str, str]]:
        """Stub: Get list of mounted drives."""
        raise self._not_implemented_error("Windows filesystem mount checking")

    def check_kernel_parameter(self, parameter: str) -> str | None:
        """Stub: Get registry or system parameter value."""
        raise self._not_implemented_error("Windows registry/system parameter checks")

    def check_service_status(self, service_name: str) -> dict[str, Any]:
        """Stub: Check Windows service status."""
        raise self._not_implemented_error("Windows service status checking")

    def check_command_exists(self, command: str) -> bool:
        """Stub: Check if a command exists in PATH."""
        raise self._not_implemented_error("Windows command existence checking")

    def check_file_exists(self, file_path: str) -> bool:
        """Stub: Check if a file exists."""
        raise self._not_implemented_error("Windows file existence checking")


# Future implementation notes for Windows support:
# - Use PowerShell cmdlets: Get-NetTCPConnection, Get-Service, Get-ItemProperty
# - Registry checks via winreg module
# - Windows Defender/Firewall status via WMI
# - BitLocker encryption status
# - TPM availability checks
# - Windows Update configuration
# - Default password policies (net accounts, Get-LocalUser)
