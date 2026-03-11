"""
Security Analyzer - Performs security assessment on connected Android devices.
Evaluates device security posture and generates risk scores.
"""

from typing import Dict, Any, List, Tuple
from datetime import datetime, timedelta


class SecurityAnalyzer:
    """Analyzes device security posture and generates risk assessments."""

    # Risk level constants
    CRITICAL = "🔴 CRITICAL"
    HIGH = "🟠 HIGH"
    MEDIUM = "🟡 MEDIUM"
    LOW = "🟢 LOW"
    INFO = "ℹ️  INFO"

    def __init__(self):
        self.findings: List[Dict[str, Any]] = []
        self.risk_score = 0
        self.max_score = 0

    def analyze(self, device_data: Dict[str, Any]) -> Dict[str, Any]:
        """Perform complete security analysis on device data."""
        self.findings = []
        self.risk_score = 0
        self.max_score = 0

        security_info = device_data.get("security_info", {})
        software_info = device_data.get("software_info", {})
        basic_info = device_data.get("basic_info", {})

        # Run all checks
        self._check_android_version(software_info)
        self._check_security_patch(security_info)
        self._check_encryption(security_info)
        self._check_bootloader(security_info)
        self._check_root(security_info)
        self._check_selinux(security_info)
        self._check_usb_debugging(security_info)
        self._check_verified_boot(security_info)
        self._check_lock_screen(security_info)
        self._check_frp(security_info)
        self._check_tee(security_info)
        self._check_custom_rom(software_info)

        # Calculate overall grade
        grade = self._calculate_grade()

        return {
            "findings": self.findings,
            "risk_score": self.risk_score,
            "max_score": self.max_score,
            "grade": grade,
            "summary": self._generate_summary(grade),
        }

    def _add_finding(self, category: str, risk: str, title: str,
                     detail: str, recommendation: str = "", points: int = 10):
        """Add a security finding."""
        self.max_score += points
        risk_points = {
            self.CRITICAL: points,
            self.HIGH: int(points * 0.75),
            self.MEDIUM: int(points * 0.5),
            self.LOW: int(points * 0.25),
            self.INFO: 0,
        }
        self.risk_score += risk_points.get(risk, 0)

        self.findings.append({
            "category": category,
            "risk": risk,
            "title": title,
            "detail": detail,
            "recommendation": recommendation,
        })

    def _check_android_version(self, software_info: Dict):
        """Check if Android version is current."""
        version = software_info.get("Android Version", "")
        try:
            ver_num = float(version.split(".")[0]) if version else 0
        except ValueError:
            ver_num = 0

        if ver_num >= 14:
            self._add_finding("OS Version", self.LOW,
                              "Android Version Up to Date",
                              f"Running Android {version} — latest major release.",
                              points=10)
        elif ver_num >= 12:
            self._add_finding("OS Version", self.MEDIUM,
                              "Android Version Slightly Outdated",
                              f"Running Android {version}. Consider updating.",
                              "Update to the latest Android version for security patches.",
                              points=10)
        elif ver_num >= 10:
            self._add_finding("OS Version", self.HIGH,
                              "Android Version Outdated",
                              f"Running Android {version}. Missing critical security features.",
                              "Upgrade to Android 12+ for improved security.",
                              points=10)
        elif ver_num > 0:
            self._add_finding("OS Version", self.CRITICAL,
                              "Android Version Severely Outdated",
                              f"Running Android {version}. No longer receiving security updates.",
                              "URGENT: Upgrade device or OS immediately.",
                              points=10)

    def _check_security_patch(self, security_info: Dict):
        """Check security patch freshness."""
        patch = security_info.get("Security Patch Level", "")
        if not patch or patch == "N/A":
            self._add_finding("Patch Level", self.HIGH,
                              "Security Patch Level Unknown",
                              "Could not determine security patch level.",
                              points=15)
            return

        try:
            patch_date = datetime.strptime(patch, "%Y-%m-%d")
            age = datetime.now() - patch_date
            months_old = age.days / 30

            if months_old <= 2:
                self._add_finding("Patch Level", self.LOW,
                                  "Security Patches Current",
                                  f"Last patched: {patch} ({int(months_old)} months ago).",
                                  points=15)
            elif months_old <= 6:
                self._add_finding("Patch Level", self.MEDIUM,
                                  "Security Patches Aging",
                                  f"Last patched: {patch} ({int(months_old)} months ago).",
                                  "Check for system updates in Settings.",
                                  points=15)
            elif months_old <= 12:
                self._add_finding("Patch Level", self.HIGH,
                                  "Security Patches Outdated",
                                  f"Last patched: {patch} ({int(months_old)} months ago). Known vulnerabilities exist.",
                                  "Update immediately via Settings > System > System Update.",
                                  points=15)
            else:
                self._add_finding("Patch Level", self.CRITICAL,
                                  "Security Patches Severely Outdated",
                                  f"Last patched: {patch} ({int(months_old)} months ago). Device is vulnerable.",
                                  "URGENT: Update device. If no updates available, consider replacing.",
                                  points=15)
        except ValueError:
            self._add_finding("Patch Level", self.MEDIUM,
                              "Security Patch Date Unparseable",
                              f"Patch level reported as: {patch}",
                              points=15)

    def _check_encryption(self, security_info: Dict):
        """Check device encryption status."""
        state = security_info.get("Encryption State", "").lower()
        enc_type = security_info.get("Encryption Type", "").lower()

        if state == "encrypted":
            detail = f"Device is encrypted (Type: {enc_type or 'FBE/FDE'})."
            if "file" in enc_type:
                detail += " Using File-Based Encryption (FBE) — most secure."
            self._add_finding("Encryption", self.LOW,
                              "Device Encryption Active",
                              detail, points=15)
        elif state == "unencrypted":
            self._add_finding("Encryption", self.CRITICAL,
                              "Device NOT Encrypted!",
                              "Device storage is NOT encrypted. All data is readable if physically accessed.",
                              "Enable encryption immediately: Settings > Security > Encrypt Phone.",
                              points=15)
        else:
            self._add_finding("Encryption", self.MEDIUM,
                              "Encryption Status Unknown",
                              f"Encryption state: {state or 'N/A'}",
                              points=15)

    def _check_bootloader(self, security_info: Dict):
        """Check bootloader lock status."""
        bl_status = security_info.get("Bootloader Status", "")

        if "Locked" in bl_status:
            self._add_finding("Bootloader", self.LOW,
                              "Bootloader Locked",
                              "Bootloader is locked — prevents unauthorized firmware modification.",
                              points=10)
        elif "Unlocked" in bl_status:
            self._add_finding("Bootloader", self.CRITICAL,
                              "Bootloader UNLOCKED!",
                              "Device bootloader is unlocked. Custom firmware can be flashed, "
                              "and Verified Boot is compromised.",
                              "Re-lock bootloader if not needed for development.",
                              points=10)
        else:
            self._add_finding("Bootloader", self.MEDIUM,
                              "Bootloader Status Unknown",
                              f"Could not determine bootloader status: {bl_status}",
                              points=10)

    def _check_root(self, security_info: Dict):
        """Check for root access."""
        root_status = security_info.get("Root Detection", "")

        if "DETECTED" in root_status.upper():
            self._add_finding("Root Access", self.CRITICAL,
                              "Root Access DETECTED!",
                              "Device has root (superuser) access. This bypasses Android's sandbox "
                              "security model and allows any app to access all data.",
                              "Remove root access unless required for specific purposes.",
                              points=10)
        else:
            self._add_finding("Root Access", self.LOW,
                              "No Root Access Detected",
                              "Device does not appear to be rooted. Sandbox model intact.",
                              points=10)

    def _check_selinux(self, security_info: Dict):
        """Check SELinux enforcement."""
        selinux = security_info.get("SELinux Status", "").lower()

        if "enforcing" in selinux:
            self._add_finding("SELinux", self.LOW,
                              "SELinux Enforcing",
                              "SELinux is in enforcing mode — mandatory access controls active.",
                              points=10)
        elif "permissive" in selinux:
            self._add_finding("SELinux", self.HIGH,
                              "SELinux in Permissive Mode!",
                              "SELinux is permissive — security policies are logged but not enforced.",
                              "SELinux should be set to Enforcing mode.",
                              points=10)
        elif "disabled" in selinux:
            self._add_finding("SELinux", self.CRITICAL,
                              "SELinux DISABLED!",
                              "SELinux is completely disabled. Major security control missing.",
                              "Do NOT disable SELinux on production devices.",
                              points=10)

    def _check_usb_debugging(self, security_info: Dict):
        """Check USB debugging status."""
        usb_config = security_info.get("USB Debugging", "")

        if "adb" in usb_config.lower():
            self._add_finding("USB Debugging", self.MEDIUM,
                              "USB Debugging Enabled",
                              "ADB (USB Debugging) is enabled. This allows command-line access "
                              "to the device when connected via USB.",
                              "Disable USB Debugging when not in active development: "
                              "Settings > Developer Options > USB Debugging.",
                              points=5)
        else:
            self._add_finding("USB Debugging", self.LOW,
                              "USB Debugging Properly Configured",
                              "USB configuration does not expose ADB directly.",
                              points=5)

    def _check_verified_boot(self, security_info: Dict):
        """Check Verified Boot state."""
        vb_state = security_info.get("Verified Boot State", "").lower()

        if vb_state == "green":
            self._add_finding("Verified Boot", self.LOW,
                              "Verified Boot: GREEN",
                              "Boot chain fully verified. System integrity confirmed.",
                              points=10)
        elif vb_state == "yellow":
            self._add_finding("Verified Boot", self.MEDIUM,
                              "Verified Boot: YELLOW",
                              "Custom key used for verification. Boot chain modified but verified.",
                              points=10)
        elif vb_state == "orange":
            self._add_finding("Verified Boot", self.HIGH,
                              "Verified Boot: ORANGE",
                              "Bootloader unlocked. Boot chain integrity not guaranteed.",
                              "Consider re-locking bootloader for production use.",
                              points=10)
        elif vb_state == "red":
            self._add_finding("Verified Boot", self.CRITICAL,
                              "Verified Boot: RED",
                              "Boot verification FAILED. System integrity compromised.",
                              "Device may be running tampered firmware!",
                              points=10)

    def _check_lock_screen(self, security_info: Dict):
        """Check lock screen type."""
        lock_type = security_info.get("Device Lock", "")

        try:
            lock_val = int(lock_type) if lock_type and lock_type != "N/A" else -1
        except ValueError:
            lock_val = -1

        lock_map = {
            0: ("None", self.CRITICAL, "No lock screen set!"),
            65536: ("Pattern", self.MEDIUM, "Pattern lock — moderate security."),
            131072: ("PIN", self.MEDIUM, "PIN lock — moderate security."),
            262144: ("Password", self.LOW, "Password lock — good security."),
            327680: ("Password", self.LOW, "Complex password — strong security."),
        }

        if lock_val in lock_map:
            name, risk, detail = lock_map[lock_val]
            rec = "Set a strong PIN or password." if risk != self.LOW else ""
            self._add_finding("Lock Screen", risk,
                              f"Lock Screen: {name}", detail, rec, points=10)
        elif lock_val > 0:
            self._add_finding("Lock Screen", self.LOW,
                              "Lock Screen Active",
                              f"Lock screen is configured (type code: {lock_val}).",
                              points=10)

    def _check_frp(self, security_info: Dict):
        """Check Factory Reset Protection."""
        frp = security_info.get("FRP Status", "")

        if "Enabled" in frp:
            self._add_finding("FRP", self.LOW,
                              "Factory Reset Protection Active",
                              "FRP is enabled — device is protected against unauthorized factory resets.",
                              points=5)
        else:
            self._add_finding("FRP", self.INFO,
                              "FRP Status Indeterminate",
                              f"FRP status: {frp}", points=5)

    def _check_tee(self, security_info: Dict):
        """Check Trusted Execution Environment."""
        tee = security_info.get("TEE Implementation", "")
        gk = security_info.get("Keystore Type", "")

        if tee or gk:
            self._add_finding("TEE/Keystore", self.LOW,
                              "Hardware Security Module Present",
                              f"TEE: {tee or 'N/A'} | Gatekeeper: {gk or 'N/A'}. "
                              "Cryptographic keys are protected in hardware.",
                              points=10)
        else:
            self._add_finding("TEE/Keystore", self.MEDIUM,
                              "Hardware Security Module Unknown",
                              "Could not detect TEE or hardware-backed keystore.",
                              points=10)

    def _check_custom_rom(self, software_info: Dict):
        """Check for custom ROM."""
        rom = software_info.get("Custom ROM", "")

        if rom and "Not Detected" not in rom and "Stock" not in rom:
            self._add_finding("Custom ROM", self.HIGH,
                              "Custom ROM Detected",
                              f"Device is running: {rom}. Custom ROMs may lack "
                              "vendor security patches and SafetyNet attestation.",
                              "Ensure custom ROM is from a reputable source and kept updated.",
                              points=5)

    def _calculate_grade(self) -> Dict[str, str]:
        """Calculate overall security grade."""
        if self.max_score == 0:
            return {"letter": "?", "label": "Insufficient Data", "color": "white"}

        risk_percentage = (self.risk_score / self.max_score) * 100

        if risk_percentage <= 10:
            return {"letter": "A+", "label": "Excellent Security", "color": "green"}
        elif risk_percentage <= 20:
            return {"letter": "A", "label": "Strong Security", "color": "green"}
        elif risk_percentage <= 35:
            return {"letter": "B", "label": "Good Security", "color": "cyan"}
        elif risk_percentage <= 50:
            return {"letter": "C", "label": "Moderate Security", "color": "yellow"}
        elif risk_percentage <= 70:
            return {"letter": "D", "label": "Weak Security", "color": "bright_red"}
        else:
            return {"letter": "F", "label": "Critical Risk", "color": "red"}

    def _generate_summary(self, grade: Dict[str, str]) -> str:
        """Generate human-readable security summary."""
        critical = sum(1 for f in self.findings if "CRITICAL" in f["risk"])
        high = sum(1 for f in self.findings if "HIGH" in f["risk"])
        medium = sum(1 for f in self.findings if "MEDIUM" in f["risk"])
        low = sum(1 for f in self.findings if "LOW" in f["risk"])

        summary = f"Security Grade: {grade['letter']} — {grade['label']}\n"
        summary += f"Risk Score: {self.risk_score}/{self.max_score}\n"
        summary += f"Findings: {critical} Critical, {high} High, {medium} Medium, {low} Low"
        return summary
