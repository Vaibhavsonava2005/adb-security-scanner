"""
Device Info Collector - Extracts comprehensive device information via ADB.
Gathers hardware, software, network, and security-related details.
"""

from typing import Dict, Any, Optional
from .adb_core import ADBCore


class DeviceInfoCollector:
    """Collects comprehensive device information via ADB."""

    def __init__(self, adb: ADBCore):
        self.adb = adb

    def collect_all(self) -> Dict[str, Any]:
        """Collect all available device information."""
        return {
            "basic_info": self.get_basic_info(),
            "hardware_info": self.get_hardware_info(),
            "software_info": self.get_software_info(),
            "display_info": self.get_display_info(),
            "network_info": self.get_network_info(),
            "battery_info": self.get_battery_info(),
            "storage_info": self.get_storage_info(),
            "security_info": self.get_security_info(),
        }

    def get_basic_info(self) -> Dict[str, str]:
        """Get basic device identification info."""
        return {
            "Device Name": self.adb.get_prop("ro.product.device"),
            "Brand": self.adb.get_prop("ro.product.brand"),
            "Manufacturer": self.adb.get_prop("ro.product.manufacturer"),
            "Model": self.adb.get_prop("ro.product.model"),
            "Product": self.adb.get_prop("ro.product.name"),
            "Serial Number": self.adb.shell("getprop ro.serialno"),
            "IMEI": self._get_imei(),
            "Build Number": self.adb.get_prop("ro.build.display.id"),
        }

    def get_hardware_info(self) -> Dict[str, str]:
        """Get hardware specifications."""
        cpu_info = self.adb.shell("cat /proc/cpuinfo | head -20")
        cpu_cores = self.adb.shell("nproc")
        cpu_arch = self.adb.get_prop("ro.product.cpu.abi")

        mem_total = self.adb.shell("cat /proc/meminfo | grep MemTotal")
        mem_available = self.adb.shell("cat /proc/meminfo | grep MemAvailable")

        return {
            "Processor (SoC)": self.adb.get_prop("ro.hardware"),
            "CPU Architecture": cpu_arch,
            "CPU Cores": cpu_cores,
            "Chipset": self.adb.get_prop("ro.board.platform"),
            "Total RAM": self._parse_meminfo(mem_total),
            "Available RAM": self._parse_meminfo(mem_available),
            "GPU Renderer": self.adb.get_prop("ro.hardware.egl"),
        }

    def get_software_info(self) -> Dict[str, str]:
        """Get software and OS information."""
        return {
            "Android Version": self.adb.get_prop("ro.build.version.release"),
            "SDK Version (API Level)": self.adb.get_prop("ro.build.version.sdk"),
            "Build Type": self.adb.get_prop("ro.build.type"),
            "Build Fingerprint": self.adb.get_prop("ro.build.fingerprint"),
            "Kernel Version": self.adb.shell("uname -r"),
            "Baseband Version": self.adb.get_prop("gsm.version.baseband"),
            "Build Date": self.adb.get_prop("ro.build.date"),
            "Custom ROM": self._detect_custom_rom(),
        }

    def get_display_info(self) -> Dict[str, str]:
        """Get display information."""
        wm_size = self.adb.shell("wm size")
        wm_density = self.adb.shell("wm density")

        return {
            "Resolution": wm_size.replace("Physical size: ", "") if wm_size else "N/A",
            "Density (DPI)": wm_density.replace("Physical density: ", "") if wm_density else "N/A",
        }

    def get_network_info(self) -> Dict[str, str]:
        """Get network configuration info."""
        wifi_info = self.adb.shell("dumpsys wifi | grep 'mWifiInfo'")
        ip_addr = self.adb.shell("ip addr show wlan0 | grep 'inet '")

        return {
            "Wi-Fi MAC": self.adb.shell("cat /sys/class/net/wlan0/address 2>/dev/null || echo 'Randomized'"),
            "IP Address": self._extract_ip(ip_addr),
            "Operator": self.adb.get_prop("gsm.sim.operator.alpha"),
            "SIM State": self.adb.get_prop("gsm.sim.state"),
            "Network Type": self.adb.get_prop("gsm.network.type"),
            "Bluetooth MAC": self.adb.get_prop("persist.service.bdroid.bdaddr"),
        }

    def get_battery_info(self) -> Dict[str, str]:
        """Get battery status."""
        battery_dump = self.adb.shell("dumpsys battery")
        info = {}
        for line in battery_dump.split("\n"):
            line = line.strip()
            if "level:" in line:
                info["Battery Level"] = line.split(":")[1].strip() + "%"
            elif "status:" in line:
                status_code = line.split(":")[1].strip()
                status_map = {"1": "Unknown", "2": "Charging", "3": "Discharging",
                              "4": "Not Charging", "5": "Full"}
                info["Status"] = status_map.get(status_code, status_code)
            elif "health:" in line:
                health_code = line.split(":")[1].strip()
                health_map = {"1": "Unknown", "2": "Good", "3": "Overheat",
                              "4": "Dead", "5": "Over Voltage", "6": "Failure"}
                info["Health"] = health_map.get(health_code, health_code)
            elif "temperature:" in line:
                temp = line.split(":")[1].strip()
                try:
                    info["Temperature"] = f"{int(temp) / 10}°C"
                except ValueError:
                    info["Temperature"] = temp
            elif "technology:" in line:
                info["Technology"] = line.split(":")[1].strip()
        return info

    def get_storage_info(self) -> Dict[str, str]:
        """Get storage information."""
        df_output = self.adb.shell("df /data | tail -1")
        parts = df_output.split()

        info = {"Internal Storage": "N/A"}
        if len(parts) >= 4:
            try:
                total = int(parts[1]) / 1024 / 1024  # Convert to GB
                used = int(parts[2]) / 1024 / 1024
                available = int(parts[3]) / 1024 / 1024
                info = {
                    "Total Storage": f"{total:.1f} GB",
                    "Used Storage": f"{used:.1f} GB",
                    "Available Storage": f"{available:.1f} GB",
                    "Usage Percentage": f"{(used/total*100):.1f}%" if total > 0 else "N/A",
                }
            except (ValueError, ZeroDivisionError):
                pass

        # Check for SD card
        sd_check = self.adb.shell("ls /storage/sdcard1 2>/dev/null || ls /mnt/media_rw 2>/dev/null")
        info["External SD Card"] = "Detected" if sd_check else "Not Detected"

        return info

    def get_security_info(self) -> Dict[str, str]:
        """Get security-relevant information."""
        return {
            "Security Patch Level": self.adb.get_prop("ro.build.version.security_patch"),
            "Encryption State": self.adb.get_prop("ro.crypto.state"),
            "Encryption Type": self.adb.get_prop("ro.crypto.type"),
            "Verified Boot State": self.adb.get_prop("ro.boot.verifiedbootstate"),
            "Bootloader Status": self._get_bootloader_status(),
            "USB Debugging": self.adb.get_prop("persist.sys.usb.config"),
            "SELinux Status": self.adb.shell("getenforce"),
            "Root Detection": self._detect_root(),
            "Device Lock": self.adb.shell("settings get secure lockscreen.password_type") or "N/A",
            "FRP Status": self._check_frp(),
            "TEE Implementation": self.adb.get_prop("ro.hardware.keystore"),
            "Keystore Type": self.adb.get_prop("ro.hardware.gatekeeper"),
        }

    # ─── Helper Methods ───────────────────────────────────────────

    def _get_imei(self) -> str:
        """Try to get IMEI (requires root or specific permissions)."""
        result = self.adb.shell("service call iphonesubinfo 1 2>/dev/null")
        if "'" in result:
            # Parse the service call output
            imei_parts = []
            for line in result.split("\n"):
                match_parts = line.split("'")
                if len(match_parts) >= 2:
                    imei_parts.append(match_parts[1].replace(".", "").replace(" ", ""))
            imei = "".join(imei_parts).strip()
            if imei and len(imei) >= 14:
                return imei
        return "Requires elevated permissions"

    def _parse_meminfo(self, mem_line: str) -> str:
        """Parse /proc/meminfo output to human-readable format."""
        if not mem_line:
            return "N/A"
        parts = mem_line.split()
        if len(parts) >= 2:
            try:
                kb = int(parts[1])
                gb = kb / 1024 / 1024
                return f"{gb:.1f} GB ({kb} kB)"
            except ValueError:
                pass
        return mem_line

    def _extract_ip(self, ip_line: str) -> str:
        """Extract IP address from ip addr output."""
        if not ip_line:
            return "Not connected"
        parts = ip_line.strip().split()
        if len(parts) >= 2:
            return parts[1].split("/")[0]
        return "N/A"

    def _detect_custom_rom(self) -> str:
        """Detect if a custom ROM is installed."""
        lineage = self.adb.get_prop("ro.lineage.version")
        if lineage:
            return f"LineageOS {lineage}"
        cm = self.adb.get_prop("ro.cm.version")
        if cm:
            return f"CyanogenMod {cm}"
        pixel = self.adb.get_prop("ro.pixel.version")
        if pixel:
            return f"Pixel Experience {pixel}"
        return "Stock / Not Detected"

    def _get_bootloader_status(self) -> str:
        """Check bootloader lock status."""
        state = self.adb.get_prop("ro.boot.flash.locked")
        if state == "1":
            return "🔒 Locked"
        elif state == "0":
            return "🔓 Unlocked"
        # Try alternative property
        state = self.adb.get_prop("ro.boot.verifiedbootstate")
        if state == "green":
            return "🔒 Locked (Verified)"
        elif state == "orange":
            return "🔓 Unlocked"
        return "Unknown"

    def _detect_root(self) -> str:
        """Check if device is rooted."""
        checks = [
            self.adb.shell("which su 2>/dev/null"),
            self.adb.shell("ls /system/app/Superuser.apk 2>/dev/null"),
            self.adb.shell("ls /system/xbin/su 2>/dev/null"),
            self.adb.shell("ls /sbin/su 2>/dev/null"),
        ]
        for check in checks:
            if check and "not found" not in check.lower() and "no such" not in check.lower():
                return "⚠️  Root DETECTED"
        return "✅ No Root Detected"

    def _check_frp(self) -> str:
        """Check Factory Reset Protection status."""
        frp = self.adb.shell("content query --uri content://settings/secure --where \"name='user_setup_complete'\" 2>/dev/null")
        if "value=1" in frp:
            return "Enabled (Setup Complete)"
        elif "value=0" in frp:
            return "Pending Setup"
        return "Cannot determine"
