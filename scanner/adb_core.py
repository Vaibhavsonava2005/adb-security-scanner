"""
ADB Core Module - Handles ADB connection and command execution.
Provides low-level ADB interface for the security scanner.
"""

import subprocess
import re
import time
from typing import Optional, List, Dict, Tuple


class ADBConnectionError(Exception):
    """Raised when ADB connection fails."""
    pass


class ADBCore:
    """Core ADB interface for communicating with Android devices."""

    def __init__(self, adb_path: str = "adb"):
        self.adb_path = adb_path
        self._verify_adb_installation()

    def _verify_adb_installation(self):
        """Verify that ADB is installed and accessible."""
        try:
            result = subprocess.run(
                [self.adb_path, "version"],
                capture_output=True, text=True, timeout=10
            )
            if result.returncode != 0:
                raise ADBConnectionError("ADB command failed. Ensure ADB is installed.")
            version_match = re.search(r"Android Debug Bridge version ([\d.]+)", result.stdout)
            self.adb_version = version_match.group(1) if version_match else "Unknown"
        except FileNotFoundError:
            raise ADBConnectionError(
                "ADB not found! Please install Android Platform Tools.\n"
                "Download: https://developer.android.com/tools/releases/platform-tools"
            )
        except subprocess.TimeoutExpired:
            raise ADBConnectionError("ADB timed out. Check if ADB server is running.")

    def run_command(self, args: List[str], timeout: int = 15) -> Tuple[str, str, int]:
        """Run an ADB command and return (stdout, stderr, returncode)."""
        cmd = [self.adb_path] + args
        try:
            result = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout,
                encoding='utf-8', errors='replace'
            )
            return result.stdout.strip(), result.stderr.strip(), result.returncode
        except subprocess.TimeoutExpired:
            return "", "Command timed out", -1
        except Exception as e:
            return "", str(e), -1

    def shell(self, command: str, timeout: int = 15) -> str:
        """Run a shell command on the connected device."""
        stdout, stderr, rc = self.run_command(["shell", command], timeout)
        return stdout if stdout else stderr

    def get_prop(self, prop_name: str) -> str:
        """Get a system property from the device."""
        return self.shell(f"getprop {prop_name}").strip()

    def get_connected_devices(self) -> List[Dict[str, str]]:
        """Get a list of connected devices with their status."""
        stdout, _, _ = self.run_command(["devices", "-l"])
        devices = []
        for line in stdout.split("\n")[1:]:  # Skip header
            line = line.strip()
            if not line:
                continue
            parts = line.split()
            if len(parts) >= 2:
                device_info = {
                    "serial": parts[0],
                    "status": parts[1],
                }
                # Parse additional info like model, device, transport_id
                for part in parts[2:]:
                    if ":" in part:
                        key, value = part.split(":", 1)
                        device_info[key] = value
                devices.append(device_info)
        return devices

    def wait_for_device(self, timeout: int = 30) -> bool:
        """Wait for a device to be connected."""
        try:
            result = subprocess.run(
                [self.adb_path, "wait-for-device"],
                capture_output=True, text=True, timeout=timeout
            )
            return result.returncode == 0
        except subprocess.TimeoutExpired:
            return False

    def start_server(self) -> bool:
        """Start the ADB server."""
        _, _, rc = self.run_command(["start-server"])
        return rc == 0

    def kill_server(self) -> bool:
        """Kill the ADB server."""
        _, _, rc = self.run_command(["kill-server"])
        return rc == 0
