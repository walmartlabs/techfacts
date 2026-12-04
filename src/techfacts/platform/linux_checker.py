# Copyright (c) Walmart Inc.
#
# This source code is licensed under the Apache 2.0 license found in the
# LICENSE file in the root directory of this source tree.

"""Linux-specific platform validation implementations."""

import os
import subprocess
from typing import Any

from techfacts.exceptions import ControlCheckError
from techfacts.platform.detector import PlatformChecker, PlatformInfo


class LinuxChecker(PlatformChecker):
    """
    Linux-specific implementation of platform validation checks.

    Prioritizes Linux validation as per project requirements. Uses standard
    Linux commands (netstat, ss, sysctl, systemctl, etc.) for checks.
    """

    def __init__(self, platform_info: PlatformInfo) -> None:
        super().__init__(platform_info)
        self._check_required_commands()

    def _check_required_commands(self) -> None:
        """Verify that required Linux commands are available."""
        # These are nice-to-have but not all are strictly required
        # We'll check for alternatives during runtime
        pass

    def _run_command(
        self, command: list[str], check: bool = False
    ) -> subprocess.CompletedProcess[str]:
        """
        Run a shell command and return the result.

        Args:
            command: Command and arguments as a list
            check: Whether to raise exception on non-zero exit code

        Returns:
            CompletedProcess with stdout/stderr
        """
        try:
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                check=check,
                timeout=10,
            )
            return result
        except subprocess.TimeoutExpired as e:
            raise ControlCheckError(f"Command timed out: {' '.join(command)}") from e
        except Exception as e:
            raise ControlCheckError(f"Failed to run command: {e}") from e

    def check_listening_ports(self) -> list[dict[str, Any]]:
        """
        Get list of listening network ports using ss or netstat.

        Returns:
            List of dicts with keys: port, protocol, address
        """
        ports = []

        # Try 'ss' first (modern replacement for netstat)
        if self.check_command_exists("ss"):
            result = self._run_command(["ss", "-tuln"])
            if result.returncode == 0:
                # Parse ss output
                for line in result.stdout.splitlines():
                    if line.startswith("tcp") or line.startswith("udp"):
                        parts = line.split()
                        if len(parts) >= 5:
                            protocol = parts[0].upper()
                            local_address = parts[4]

                            # Extract port from address (format: address:port or [ipv6]:port)
                            if ":" in local_address:
                                port_str = local_address.rsplit(":", 1)[-1]
                                try:
                                    port = int(port_str)
                                    ports.append(
                                        {
                                            "port": port,
                                            "protocol": protocol,
                                            "address": local_address,
                                        }
                                    )
                                except ValueError:
                                    continue

        # Fallback to netstat if ss not available
        elif self.check_command_exists("netstat"):
            result = self._run_command(["netstat", "-tuln"])
            if result.returncode == 0:
                for line in result.stdout.splitlines():
                    if line.startswith("tcp") or line.startswith("udp"):
                        parts = line.split()
                        if len(parts) >= 4:
                            protocol = parts[0].upper()
                            local_address = parts[3]

                            if ":" in local_address:
                                port_str = local_address.rsplit(":", 1)[-1]
                                try:
                                    port = int(port_str)
                                    ports.append(
                                        {
                                            "port": port,
                                            "protocol": protocol,
                                            "address": local_address,
                                        }
                                    )
                                except ValueError:
                                    continue

        return ports

    def check_ssh_config(self, config_path: str | None = None) -> dict[str, str]:
        """
        Parse SSH server configuration from sshd_config.

        Args:
            config_path: Path to sshd_config (defaults to /etc/ssh/sshd_config)

        Returns:
            Dict mapping config directives to their values
        """
        if config_path is None:
            config_path = "/etc/ssh/sshd_config"

        config = {}

        if not os.path.exists(config_path):
            raise ControlCheckError(f"SSH config file not found: {config_path}")

        try:
            with open(config_path) as f:
                for line in f:
                    line = line.strip()
                    # Skip comments and empty lines
                    if not line or line.startswith("#"):
                        continue

                    # Parse directive value pairs
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        directive, value = parts
                        config[directive.lower()] = value

        except Exception as e:
            raise ControlCheckError(f"Failed to read SSH config: {e}") from e

        return config

    def check_filesystem_mounts(self) -> list[dict[str, str]]:
        """
        Get list of mounted filesystems from /proc/mounts.

        Returns:
            List of dicts with keys: mount_point, device, fstype, options
        """
        mounts = []

        try:
            with open("/proc/mounts") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4:
                        mounts.append(
                            {
                                "device": parts[0],
                                "mount_point": parts[1],
                                "fstype": parts[2],
                                "options": parts[3],
                            }
                        )
        except Exception as e:
            raise ControlCheckError(f"Failed to read mount information: {e}") from e

        return mounts

    def check_kernel_parameter(self, parameter: str) -> str | None:
        """
        Get kernel parameter value using sysctl.

        Args:
            parameter: Parameter name (e.g., net.ipv4.ip_forward)

        Returns:
            Parameter value as string, or None if not found
        """
        if not self.check_command_exists("sysctl"):
            raise ControlCheckError("sysctl command not available")

        result = self._run_command(["sysctl", "-n", parameter])

        if result.returncode == 0:
            return result.stdout.strip()

        return None

    def check_service_status(self, service_name: str) -> dict[str, Any]:
        """
        Check service status using systemctl (systemd) or service command.

        Args:
            service_name: Name of the service

        Returns:
            Dict with keys: name, running, enabled
        """
        service_info = {
            "name": service_name,
            "running": False,
            "enabled": False,
        }

        # Try systemctl first (systemd)
        if self.check_command_exists("systemctl"):
            # Check if running
            result = self._run_command(["systemctl", "is-active", service_name])
            service_info["running"] = result.returncode == 0

            # Check if enabled
            result = self._run_command(["systemctl", "is-enabled", service_name])
            service_info["enabled"] = result.returncode == 0

        # Fallback to service command
        elif self.check_command_exists("service"):
            result = self._run_command(["service", service_name, "status"])
            service_info["running"] = result.returncode == 0

        return service_info

    def check_command_exists(self, command: str) -> bool:
        """
        Check if a command exists using 'which'.

        Args:
            command: Command name to check

        Returns:
            True if command exists, False otherwise
        """
        result = self._run_command(["which", command])
        return result.returncode == 0

    def check_file_exists(self, file_path: str) -> bool:
        """
        Check if a file exists.

        Args:
            file_path: Path to the file

        Returns:
            True if file exists, False otherwise
        """
        return os.path.exists(file_path)

    def check_forbidden_binaries(self, binaries: list[str]) -> list[str]:
        """
        Check which forbidden binaries are present on the system.

        Args:
            binaries: List of binary names to check (e.g., ['gcc', 'gdb', 'make'])

        Returns:
            List of binaries that were found
        """
        found = []
        for binary in binaries:
            if self.check_command_exists(binary):
                found.append(binary)
        return found
