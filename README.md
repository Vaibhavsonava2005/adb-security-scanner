# 🛡️ ADB Security Scanner

**Professional Android Device Security Audit Tool**

A powerful Python-based tool that auto-detects connected Android devices via USB and performs a comprehensive security assessment. Generates beautiful terminal output and detailed reports in multiple formats.

---

## ✨ Features

- **🔌 Auto-Detection**: Automatically detects Android devices connected via USB
- **📱 Complete Device Info**: Pulls 50+ data points across 8 categories
- **🔐 Security Analysis**: Evaluates 12+ security aspects with risk scoring  
- **📊 Security Grading**: A+ through F letter grade with detailed findings
- **📄 Multi-Format Reports**: Text, HTML (with dark UI), and JSON exports
- **🎨 Beautiful CLI**: Rich-powered terminal interface with colors and spinners

## 📋 Categories Scanned

| Category | Details |
|----------|---------|
| Device Overview | Brand, Model, Serial, IMEI, Build Number |
| Hardware | SoC, CPU, RAM, GPU, Architecture |
| Software | Android Version, SDK, Kernel, ROM detection |
| Display | Resolution, Density |
| Network | Wi-Fi, IP, Operator, SIM, Bluetooth |
| Battery | Level, Health, Temperature, Technology |
| Storage | Total, Used, Available, SD Card |
| Security | Encryption, Bootloader, Root, SELinux, TEE, FRP |

## 🔐 Security Checks

- Android Version currency
- Security patch freshness
- Device encryption (FBE/FDE)
- Bootloader lock status
- Root detection
- SELinux enforcement
- USB debugging status
- Verified Boot state
- Lock screen configuration
- Factory Reset Protection (FRP)
- TEE/Hardware Keystore
- Custom ROM detection

## 🚀 Quick Start

### Prerequisites

1. **Python 3.8+** installed
2. **ADB (Android Debug Bridge)** installed
   - Download: https://developer.android.com/tools/releases/platform-tools
   - Add to your system PATH

### Installation

```bash
cd adb-security-scanner
pip install -r requirements.txt
```

### Usage

```bash
# Auto-scan connected device (generates all report formats)
python main.py

# Wait for device connection
python main.py --wait

# Generate only HTML report
python main.py --format html

# Custom output filename
python main.py --output my_audit

# Specify ADB path
python main.py --adb-path "C:\platform-tools\adb.exe"
```

### Connecting Your Phone

1. Enable **Developer Options**: Settings → About Phone → tap "Build Number" 7 times
2. Enable **USB Debugging**: Settings → Developer Options → USB Debugging  
3. Connect phone via USB cable
4. Accept the "Allow USB debugging?" prompt on your phone
5. Run `python main.py`

## 📄 Reports

Reports are saved to the `reports/` directory:

- **Text Report** (`.txt`): Plain text, terminal-friendly
- **HTML Report** (`.html`): Beautiful dark-themed web report, open in browser
- **JSON Report** (`.json`): Machine-readable for further processing

## ⚠️ Disclaimer

This tool is for **educational and authorized security auditing purposes only**. Only use on devices you own or have explicit permission to audit. The tool performs **read-only** operations — it does not modify any device settings or data.

## 📝 License

MIT License — Free for educational and personal use.
