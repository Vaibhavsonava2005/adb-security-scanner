"""
ADB Security Scanner — Main CLI Application
A professional Android device security auditing tool.

Auto-detects connected Android devices via USB, collects comprehensive
device information, performs security analysis, and generates detailed reports.

Usage:
    python main.py                    # Auto-scan connected device
    python main.py --wait             # Wait for device connection
    python main.py --output report    # Custom output filename
    python main.py --format html      # Output format (text, html, json, all)
"""

import sys
import os
import time
import argparse
from datetime import datetime

try:
    from rich.console import Console
    from rich.panel import Panel
    from rich.table import Table
    from rich.progress import Progress, SpinnerColumn, TextColumn
    from rich.text import Text
    from rich.columns import Columns
    from rich.layout import Layout
    from rich import box
    RICH_AVAILABLE = True
except ImportError:
    RICH_AVAILABLE = False

from scanner.adb_core import ADBCore, ADBConnectionError
from scanner.device_info import DeviceInfoCollector
from scanner.security_analyzer import SecurityAnalyzer
from scanner.report_generator import ReportGenerator


# ─── Banner ───────────────────────────────────────────────────────────

BANNER = r"""
    ╔══════════════════════════════════════════════════════════════╗
    ║           █████╗ ██████╗ ██████╗                            ║
    ║          ██╔══██╗██╔══██╗██╔══██╗                           ║
    ║          ███████║██║  ██║██████╔╝                            ║
    ║          ██╔══██║██║  ██║██╔══██╗                            ║
    ║          ██║  ██║██████╔╝██████╔╝                            ║
    ║          ╚═╝  ╚═╝╚═════╝ ╚═════╝                            ║
    ║      ╔═══════════════════════════════════════╗               ║
    ║      ║  SECURITY SCANNER v1.0.0              ║               ║
    ║      ║  Android Device Security Audit Tool   ║               ║
    ║      ╚═══════════════════════════════════════╝               ║
    ╚══════════════════════════════════════════════════════════════╝
"""


def print_banner(console=None):
    """Print the application banner."""
    if console and RICH_AVAILABLE:
        console.print(BANNER, style="bold bright_cyan")
    else:
        print(BANNER)


def create_info_table(title: str, data: dict, console: Console) -> Table:
    """Create a Rich table for device info section."""
    table = Table(
        title=title,
        box=box.ROUNDED,
        show_header=True,
        header_style="bold bright_cyan",
        border_style="dim cyan",
        title_style="bold bright_magenta",
        padding=(0, 1),
        expand=True,
    )
    table.add_column("Property", style="bright_white", ratio=2)
    table.add_column("Value", style="bright_green", ratio=3)

    for key, value in data.items():
        if value and str(value).strip():
            table.add_row(key, str(value))

    return table


def display_grade(grade: dict, analysis: dict, console: Console):
    """Display the security grade with beautiful formatting."""
    grade_letter = grade.get("letter", "?")
    grade_label = grade.get("label", "Unknown")
    grade_color = grade.get("color", "white")

    # Create grade display
    grade_text = Text()
    grade_text.append("\n")
    grade_text.append(f"  ╭────────────────────╮\n", style="bold " + grade_color)
    grade_text.append(f"  │                    │\n", style="bold " + grade_color)
    grade_text.append(f"  │     ", style="bold " + grade_color)
    grade_text.append(f"GRADE: {grade_letter}", style="bold " + grade_color + " reverse")
    padding = 13 - len(f"GRADE: {grade_letter}")
    grade_text.append(f"{' ' * padding}│\n", style="bold " + grade_color)
    grade_text.append(f"  │                    │\n", style="bold " + grade_color)
    grade_text.append(f"  ╰────────────────────╯\n", style="bold " + grade_color)
    grade_text.append(f"\n  {grade_label}\n", style="bold " + grade_color)
    grade_text.append(f"  Risk Score: {analysis['risk_score']}/{analysis['max_score']}\n", style="dim")

    console.print(Panel(
        grade_text,
        title="[bold bright_white]🛡️  SECURITY ASSESSMENT[/]",
        border_style=grade_color,
        padding=(1, 2),
    ))


def display_findings(findings: list, console: Console):
    """Display security findings in a formatted table."""
    table = Table(
        title="🔍 Security Findings",
        box=box.ROUNDED,
        show_header=True,
        header_style="bold bright_white",
        border_style="dim cyan",
        title_style="bold bright_magenta",
        expand=True,
    )
    table.add_column("Risk", justify="center", width=14)
    table.add_column("Finding", ratio=2)
    table.add_column("Detail", ratio=3)
    table.add_column("Recommendation", ratio=3)

    risk_styles = {
        "CRITICAL": "bold red",
        "HIGH": "bold bright_red",
        "MEDIUM": "bold yellow",
        "LOW": "bold green",
        "INFO": "bold blue",
    }

    for finding in findings:
        risk = finding["risk"]
        style = "white"
        for key, val in risk_styles.items():
            if key in risk:
                style = val
                break

        table.add_row(
            Text(risk, style=style),
            finding["title"],
            finding["detail"],
            finding.get("recommendation", "—"),
        )

    console.print(table)


def find_bundled_adb() -> str:
    """Find the bundled ADB executable in the platform-tools directory."""
    script_dir = os.path.dirname(os.path.abspath(__file__))
    bundled_adb = os.path.join(script_dir, "platform-tools", "adb.exe")
    if os.path.exists(bundled_adb):
        return bundled_adb
    # Also check without .exe for cross-platform
    bundled_adb_nox = os.path.join(script_dir, "platform-tools", "adb")
    if os.path.exists(bundled_adb_nox):
        return bundled_adb_nox
    return "adb"  # Fallback to system PATH


def main():
    """Main entry point for the ADB Security Scanner."""
    parser = argparse.ArgumentParser(
        description="ADB Security Scanner — Android Device Security Audit Tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python main.py                     Auto-scan connected device
  python main.py --wait              Wait for a device to be connected
  python main.py --format html       Generate HTML report
  python main.py --format all        Generate all report formats
  python main.py --output my_report  Custom report filename
  python main.py --adb-path /path    Specify custom ADB path
        """
    )
    parser.add_argument("--wait", action="store_true",
                        help="Wait for a device to be connected")
    parser.add_argument("--output", "-o", default="scan_report",
                        help="Output filename (without extension)")
    parser.add_argument("--format", "-f", default="all",
                        choices=["text", "html", "json", "all"],
                        help="Report output format")
    parser.add_argument("--adb-path", default=None,
                        help="Path to ADB executable (auto-detects bundled ADB)")
    parser.add_argument("--no-color", action="store_true",
                        help="Disable colored output")

    args = parser.parse_args()

    # Auto-detect ADB path: use bundled version if available
    adb_path = args.adb_path if args.adb_path else find_bundled_adb()

    # Initialize console
    if RICH_AVAILABLE and not args.no_color:
        console = Console()
    else:
        console = None

    # Print banner
    print_banner(console)

    # ─── Step 1: Initialize ADB ──────────────────────────────────
    if console:
        console.print("\n[bold cyan]▸ Initializing ADB...[/]")
    else:
        print("\n▸ Initializing ADB...")

    try:
        adb = ADBCore(adb_path)
        if console:
            console.print(f"  [green]✓[/] ADB Version: {adb.adb_version}")
        else:
            print(f"  ✓ ADB Version: {adb.adb_version}")
    except ADBConnectionError as e:
        if console:
            console.print(f"\n[bold red]✗ Error:[/] {e}")
            console.print("\n[yellow]Please install Android Platform Tools:[/]")
            console.print("  [link]https://developer.android.com/tools/releases/platform-tools[/link]")
        else:
            print(f"\n✗ Error: {e}")
            print("\nPlease install Android Platform Tools:")
            print("  https://developer.android.com/tools/releases/platform-tools")
        sys.exit(1)

    # ─── Step 2: Detect Devices ──────────────────────────────────
    if console:
        console.print("\n[bold cyan]▸ Scanning for connected devices...[/]")
    else:
        print("\n▸ Scanning for connected devices...")

    devices = adb.get_connected_devices()

    if not devices:
        if args.wait:
            if console:
                console.print("  [yellow]⏳ No devices found. Waiting for connection...[/]")
                console.print("  [dim]Connect your Android device via USB and enable USB Debugging.[/]")
            else:
                print("  ⏳ No devices found. Waiting for connection...")
                print("  Connect your Android device via USB and enable USB Debugging.")

            if adb.wait_for_device(timeout=60):
                devices = adb.get_connected_devices()

        if not devices:
            if console:
                console.print(Panel(
                    "[bold red]No Android devices detected![/]\n\n"
                    "[white]Troubleshooting steps:[/]\n"
                    "  1. Connect your phone via USB cable\n"
                    "  2. Enable [bold]Developer Options[/] (tap Build Number 7 times)\n"
                    "  3. Enable [bold]USB Debugging[/] in Developer Options\n"
                    "  4. Accept the USB debugging prompt on your phone\n"
                    "  5. Try [bold]adb devices[/] in terminal to verify",
                    title="Connection Error",
                    border_style="red",
                ))
            else:
                print("\n✗ No Android devices detected!")
                print("  1. Connect your phone via USB cable")
                print("  2. Enable Developer Options (tap Build Number 7 times)")
                print("  3. Enable USB Debugging in Developer Options")
                print("  4. Accept the USB debugging prompt on your phone")
            sys.exit(1)

    # Show detected device
    device = devices[0]
    if console:
        console.print(f"  [green]✓[/] Device found: [bold]{device['serial']}[/] ({device['status']})")
        if device.get("model"):
            console.print(f"    Model: {device['model']}")
    else:
        print(f"  ✓ Device found: {device['serial']} ({device['status']})")

    if device["status"] != "device":
        if console:
            console.print(f"  [yellow]⚠ Device status is '{device['status']}' — "
                           f"some scans may fail.[/]")
        else:
            print(f"  ⚠ Device status is '{device['status']}' — some scans may fail.")

    # ─── Step 3: Collect Device Info ─────────────────────────────
    if console:
        console.print("\n[bold cyan]▸ Collecting device information...[/]")
        with Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("[bold white]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Scanning device...", total=None)
            collector = DeviceInfoCollector(adb)
            device_data = collector.collect_all()
            progress.update(task, description="[green]✓ Scan complete!")
    else:
        print("\n▸ Collecting device information...")
        collector = DeviceInfoCollector(adb)
        device_data = collector.collect_all()
        print("  ✓ Scan complete!")

    # ─── Step 4: Display Device Info ─────────────────────────────
    if console:
        console.print()
        section_names = {
            "basic_info": "📱 Device Overview",
            "hardware_info": "⚙️  Hardware Specifications",
            "software_info": "💿 Software Information",
            "display_info": "🖥️  Display",
            "network_info": "🌐 Network Configuration",
            "battery_info": "🔋 Battery Status",
            "storage_info": "💾 Storage",
            "security_info": "🔐 Security Configuration",
        }
        for key, title in section_names.items():
            data = device_data.get(key, {})
            if data:
                console.print(create_info_table(title, data, console))
                console.print()

    # ─── Step 5: Security Analysis ───────────────────────────────
    if console:
        console.print("\n[bold cyan]▸ Performing security analysis...[/]")
        with Progress(
            SpinnerColumn(style="cyan"),
            TextColumn("[bold white]{task.description}"),
            console=console,
        ) as progress:
            task = progress.add_task("Analyzing security posture...", total=None)
            analyzer = SecurityAnalyzer()
            analysis = analyzer.analyze(device_data)
            progress.update(task, description="[green]✓ Analysis complete!")
    else:
        print("\n▸ Performing security analysis...")
        analyzer = SecurityAnalyzer()
        analysis = analyzer.analyze(device_data)
        print("  ✓ Analysis complete!")

    # ─── Step 6: Display Results ─────────────────────────────────
    if console:
        console.print()
        display_grade(analysis["grade"], analysis, console)
        console.print()
        display_findings(analysis["findings"], console)
    else:
        print(f"\n  Grade: {analysis['grade']['letter']} — {analysis['grade']['label']}")
        print(f"  Risk: {analysis['risk_score']}/{analysis['max_score']}")
        for f in analysis["findings"]:
            print(f"  [{f['risk']}] {f['title']}: {f['detail']}")

    # ─── Step 7: Generate Reports ────────────────────────────────
    if console:
        console.print(f"\n[bold cyan]▸ Generating reports...[/]")
    else:
        print(f"\n▸ Generating reports...")

    report_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "reports")
    os.makedirs(report_dir, exist_ok=True)

    reporter = ReportGenerator()
    generated = []

    timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base_name = f"{args.output}_{timestamp}"

    if args.format in ("text", "all"):
        path = os.path.join(report_dir, f"{base_name}.txt")
        reporter.generate_text_report(device_data, analysis, path)
        generated.append(("Text", path))

    if args.format in ("html", "all"):
        path = os.path.join(report_dir, f"{base_name}.html")
        reporter.generate_html_report(device_data, analysis, path)
        generated.append(("HTML", path))

    if args.format in ("json", "all"):
        path = os.path.join(report_dir, f"{base_name}.json")
        reporter.generate_json_report(device_data, analysis, path)
        generated.append(("JSON", path))

    if console:
        report_table = Table(
            title="📄 Generated Reports",
            box=box.ROUNDED,
            border_style="dim cyan",
            title_style="bold bright_magenta",
        )
        report_table.add_column("Format", style="bold cyan")
        report_table.add_column("Path", style="bright_white")
        for fmt, path in generated:
            report_table.add_row(fmt, path)
        console.print(report_table)

        console.print(Panel(
            "[bold green]✓ Scan complete![/]\n"
            "[dim]Reports saved to the 'reports' directory.[/]",
            border_style="green",
        ))
    else:
        for fmt, path in generated:
            print(f"  ✓ {fmt}: {path}")
        print("\n✓ Scan complete!")


if __name__ == "__main__":
    main()
