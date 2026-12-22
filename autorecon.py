#!/usr/bin/env python3
"""
AutoRecon - Simple Automated Recon and Reporting Tool (Nmap Wrapper)
For educational use and authorized security testing only.
"""

import ipaddress
import json
import os
import re
import subprocess
import sys
import xml.etree.ElementTree as ET
from datetime import datetime

# Folder where scan reports will be saved
REPORT_DIR = "reports"

# Maximum seconds to wait for Nmap to finish
SCAN_TIMEOUT = 300

# Regex for a valid domain name (e.g., scanme.nmap.org or localhost)
DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)"
    r"(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*$"
)


def is_valid(target):
    """Return True if target is a valid IP address or domain name."""
    # Reject empty strings or values starting with '-' (prevents Nmap flag injection)
    if not target or target.startswith("-"):
        return False

    # First, check if the input is a valid IPv4 or IPv6 address
    try:
        ipaddress.ip_address(target)
        return True
    except ValueError:
        pass

    # Reject invalid IP-like values such as '999.999.999.999' (TLDs aren't all digits)
    if target.rsplit(".", 1)[-1].isdigit():
        return False

    # Otherwise, check if it matches a valid domain/hostname pattern
    return bool(DOMAIN_RE.match(target))


def run_nmap(target):
    """Run Nmap with -sV -T4 and return its raw XML output as a string."""
    # Build the command as a list (safer than a shell string)
    # -sV : detect running service names and versions
    # -T4 : faster timing template
    # -oX - : output results as XML to stdout (easy to parse reliably)
    cmd = ["nmap", "-sV", "-T4", "-oX", "-", "--", target]

    print(f"\n[*] Scanning {target} with Nmap (-sV -T4)... Please wait.")

    try:
        # Execute Nmap and capture stdout/stderr
        result = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=SCAN_TIMEOUT,
            check=False,
        )
    except FileNotFoundError:
        # Raised when the 'nmap' command is not installed or not in PATH
        raise RuntimeError(
            "Nmap is not installed. On Kali/Debian, install it with: sudo apt install nmap"
        )
    except subprocess.TimeoutExpired:
        # Raised if the scan runs longer than SCAN_TIMEOUT seconds
        raise RuntimeError(f"Scan timed out after {SCAN_TIMEOUT} seconds.")

    # Check if Nmap exited with an error
    if result.returncode != 0:
        err = result.stderr.strip() or "Unknown Nmap error."
        raise RuntimeError(f"Nmap failed: {err}")

    # Make sure we actually got XML output back
    if not result.stdout.strip():
        raise RuntimeError("Nmap returned empty output.")

    return result.stdout


def parse_xml(xml_text, target):
    """Parse Nmap XML output into a clean Python dictionary."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError as exc:
        raise RuntimeError(f"Could not parse Nmap output: {exc}")

    # Use current time if Nmap's startstr attribute is missing
    now = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    scan_time = root.attrib.get("startstr", now)

    data = {
        "target": target,
        "ip": "Unknown",
        "hostname": "N/A",
        "status": "down",
        "timestamp": scan_time,
        "ports": [],
    }

    # Find the first <host> element (if host couldn't be reached, it may be missing)
    host = root.find("host")
    if host is None:
        return data

    # Read host status (e.g., up / down)
    status_el = host.find("status")
    if status_el is not None:
        data["status"] = status_el.attrib.get("state", "unknown")

    # Read IP address (prefers IPv4/IPv6 over MAC)
    for addr in host.findall("address"):
        if addr.attrib.get("addrtype") in ("ipv4", "ipv6"):
            data["ip"] = addr.attrib.get("addr", "Unknown")
            break

    # Read resolved hostname if available
    hn_el = host.find("hostnames/hostname")
    if hn_el is not None:
        data["hostname"] = hn_el.attrib.get("name", "N/A")

    # Loop through all scanned ports and keep only open ones
    for port_el in host.findall("ports/port"):
        state_el = port_el.find("state")
        if state_el is None or state_el.attrib.get("state") != "open":
            continue

        service_el = port_el.find("service")
        name = "unknown"
        version = "N/A"

        if service_el is not None:
            name = service_el.attrib.get("name", "unknown")
            # Combine product, version, and extra info into one readable string
            product = service_el.attrib.get("product", "")
            ver = service_el.attrib.get("version", "")
            extra = service_el.attrib.get("extrainfo", "")
            parts = [p for p in (product, ver) if p]
            if extra:
                parts.append(f"({extra.strip('()')})")
            if parts:
                version = " ".join(parts)

        data["ports"].append(
            {
                "port": int(port_el.attrib.get("portid", 0)),
                "protocol": port_el.attrib.get("protocol", "tcp"),
                "service": name,
                "version": version,
            }
        )

    return data


def format_txt(data):
    """Build a clean, readable text report from parsed scan data."""
    line = "=" * 62
    dash = "-" * 62
    rows = [
        line,
        "  AutoRecon Scan Summary",
        line,
        f"  Target    : {data['target']}",
        f"  IP        : {data['ip']}",
        f"  Hostname  : {data['hostname']}",
        f"  Status    : {data['status']}",
        f"  Timestamp : {data['timestamp']}",
        dash,
    ]

    if not data["ports"]:
        rows.append("  No open ports found (host may be down or filtered).")
    else:
        rows.append(f"  {'PORT/PROTO':<13} {'SERVICE':<15} VERSION")
        rows.append(dash)
        for p in data["ports"]:
            port_col = f"{p['port']}/{p['protocol']}"
            rows.append(f"  {port_col:<13} {p['service']:<15} {p['version']}")

    rows.append(line)
    return "\n".join(rows)


def save_reports(data, text):
    """Save scan results as both .txt and .json files inside reports/."""
    # Create reports/ folder automatically if it does not exist
    os.makedirs(REPORT_DIR, exist_ok=True)

    # Make the target safe for filenames (replaces characters like ':' in IPv6)
    safe_target = re.sub(r"[^A-Za-z0-9._-]", "_", data["target"])
    stamp = datetime.now().strftime("%Y%m%d_%H%M%S")
    base = os.path.join(REPORT_DIR, f"{safe_target}_{stamp}")

    txt_path = f"{base}.txt"
    json_path = f"{base}.json"

    # Write human-readable text report
    with open(txt_path, "w", encoding="utf-8") as f:
        f.write(text + "\n")

    # Write structured JSON report
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)

    return txt_path, json_path


def main():
    """Main entry point: prompt user, run scan, print summary, save reports."""
    print("=== AutoRecon: Simple Nmap Recon & Reporting Tool ===")
    print("Notice: Only scan targets you own or have permission to test.\n")

    try:
        target = input("Enter target IP or domain (e.g., scanme.nmap.org): ").strip()
    except (KeyboardInterrupt, EOFError):
        print("\n[!] Scan cancelled.")
        sys.exit(0)

    # Validate user input before passing it to Nmap
    if not is_valid(target):
        print(f"[!] Invalid target: '{target}'. Enter a valid IP address or domain name.")
        sys.exit(1)

    try:
        xml_out = run_nmap(target)
        data = parse_xml(xml_out, target)
    except RuntimeError as err:
        print(f"[!] Error: {err}")
        sys.exit(1)
    except KeyboardInterrupt:
        print("\n[!] Scan cancelled by user.")
        sys.exit(1)

    # Format summary, display it in the terminal, and save both reports
    report_text = format_txt(data)
    print("\n" + report_text)

    txt_path, json_path = save_reports(data, report_text)
    print(f"\n[+] Text report saved : {txt_path}")
    print(f"[+] JSON report saved : {json_path}")


if __name__ == "__main__":
    main()
