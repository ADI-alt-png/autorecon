# AutoRecon

A beginner-friendly **Automated Recon and Reporting Tool** written in Python for Linux (Kali Linux). It wraps **Nmap** (`-sV -T4`), displays a clean summary of open ports and service versions in the terminal, and saves both `.txt` and `.json` reports.

> Uses only Python's standard library — no `pip install` needed.

## Features

- Validates user input (IPv4, IPv6, or domain name) and blocks flag injection
- Runs `nmap -sV -T4` safely using `subprocess.run`
- Handles missing Nmap, invalid targets, scan failures, timeouts, and `Ctrl+C`
- Parses Nmap XML output reliably with `xml.etree.ElementTree`
- Prints a formatted terminal summary
- Saves timestamped `.txt` and `.json` reports inside `reports/`

## Setup (Kali Linux / Debian)

1. Make sure Python 3 and Nmap are installed:

   ```bash
   sudo apt update
   sudo apt install python3 nmap
   ```

2. Make the script executable (optional):

   ```bash
   chmod +x autorecon.py
   ```

## Usage

Run the tool and enter a target when prompted:

```bash
python3 autorecon.py
```

### Example

```text
=== AutoRecon: Simple Nmap Recon & Reporting Tool ===
Notice: Only scan targets you own or have permission to test.

Enter target IP or domain (e.g., scanme.nmap.org): scanme.nmap.org

[*] Scanning scanme.nmap.org with Nmap (-sV -T4)... Please wait.

==============================================================
  AutoRecon Scan Summary
==============================================================
  Target    : scanme.nmap.org
  IP        : 45.33.32.156
  Hostname  : scanme.nmap.org
  Status    : up
  Timestamp : Tue Dec 22 15:24:06 2026
--------------------------------------------------------------
  PORT/PROTO    SERVICE         VERSION
--------------------------------------------------------------
  22/tcp        ssh             OpenSSH 6.6.1p1 (Ubuntu Linux; protocol 2.0)
  80/tcp        http            Apache httpd 2.4.7 (Ubuntu)
==============================================================

[+] Text report saved : reports/scanme.nmap.org_20261222_152420.txt
[+] JSON report saved : reports/scanme.nmap.org_20261222_152420.json
```

### Output Files

Both reports are created automatically inside the `reports/` folder:

- `reports/<target>_<YYYYMMDD_HHMMSS>.txt` — readable summary report
- `reports/<target>_<YYYYMMDD_HHMMSS>.json` — structured JSON for scripts or further analysis

Example JSON structure:

```json
{
  "target": "scanme.nmap.org",
  "ip": "45.33.32.156",
  "hostname": "scanme.nmap.org",
  "status": "up",
  "timestamp": "Tue Dec 22 15:24:06 2026",
  "ports": [
    {
      "port": 22,
      "protocol": "tcp",
      "service": "ssh",
      "version": "OpenSSH 6.6.1p1 (Ubuntu Linux; protocol 2.0)"
    }
  ]
}
```

## Legal Disclaimer

This tool is for **educational purposes and authorized security testing only**. Scanning networks or systems without explicit permission from the owner is illegal in many jurisdictions. Only test machines you own, lab environments, or targets that explicitly allow scanning (such as `scanme.nmap.org`).
