"""
PortSentinel — Async Network Port Scanner & Security Auditor
Usage: python portsentinel.py <host> [--ports 1-1024] [--report]
"""
import argparse
import asyncio
import datetime
import json
import socket
import sys

BANNER = r"""
  ____           _   ____            _   _            _
 |  _ \ ___  _ _| |_/ ___|  ___ _ __ | |_(_)_ __   ___| |
 | |_) / _ \| '__| __\___ \ / _ \ '_ \| __| | '_ \ / _ \ |
 |  __/ (_) | |  | |_ ___) |  __/ | | | |_| | | | |  __/ |
 |_|   \___/|_|   \__|____/ \___|_| |_|\__|_|_| |_|\___|_|

  🌐  PortSentinel v1.0 — Network Port Scanner & Auditor
"""

DANGEROUS_PORTS = {
    21:   ("FTP",        "high",   "FTP transmits data in plaintext"),
    22:   ("SSH",        "info",   "Ensure key-based auth only"),
    23:   ("Telnet",     "critical","Telnet sends everything in plaintext"),
    25:   ("SMTP",       "medium", "Open relay risk if misconfigured"),
    53:   ("DNS",        "medium", "Exposed DNS can enable amplification attacks"),
    80:   ("HTTP",       "low",    "Consider redirecting to HTTPS"),
    110:  ("POP3",       "high",   "Unencrypted email retrieval"),
    143:  ("IMAP",       "high",   "Unencrypted email access"),
    443:  ("HTTPS",      "info",   "Good — make sure TLS is up to date"),
    445:  ("SMB",        "critical","SMB exposed to internet — EternalBlue/WannaCry risk"),
    1433: ("MSSQL",      "critical","Database exposed to internet"),
    1521: ("Oracle DB",  "critical","Database exposed to internet"),
    3306: ("MySQL",      "critical","Database exposed to internet"),
    3389: ("RDP",        "critical","Remote Desktop exposed — BlueKeep risk"),
    5432: ("PostgreSQL", "critical","Database exposed to internet"),
    5900: ("VNC",        "critical","VNC exposed — remote access risk"),
    6379: ("Redis",      "critical","Redis often has no auth — full data access"),
    8080: ("HTTP-Alt",   "medium", "Alternate HTTP — check if intended to be public"),
    8443: ("HTTPS-Alt",  "low",    "Alternate HTTPS"),
    27017:("MongoDB",    "critical","MongoDB exposed — data breach risk"),
}

SEVERITY_ICON = {
    "critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢", "info": "🔵"
}


async def check_port(host: str, port: int, timeout: float = 1.0) -> bool:
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        writer.close()
        await writer.wait_closed()
        return True
    except Exception:
        return False


async def scan(host: str, ports: range, timeout: float = 1.0) -> list:
    tasks = [check_port(host, p, timeout) for p in ports]
    results = await asyncio.gather(*tasks)
    return [p for p, open_ in zip(ports, results) if open_]


def parse_ports(port_str: str) -> range:
    if "-" in port_str:
        a, b = port_str.split("-", 1)
        return range(int(a), int(b) + 1)
    return range(int(port_str), int(port_str) + 1)


def build_report(host: str, open_ports: list) -> dict:
    findings = []
    for port in open_ports:
        if port in DANGEROUS_PORTS:
            service, severity, note = DANGEROUS_PORTS[port]
        else:
            service = "Unknown"
            severity = "info"
            note = "No known risk data"
        findings.append({
            "port": port, "service": service,
            "severity": severity, "note": note
        })
    return {
        "host": host,
        "scanned_at": datetime.datetime.utcnow().isoformat() + "Z",
        "open_ports": len(open_ports),
        "findings": findings,
    }


def print_report(report: dict):
    print(f"\n  Host : {report['host']}")
    print(f"  Time : {report['scanned_at']}")
    print(f"  Open : {report['open_ports']} port(s)\n")
    print(f"  {'PORT':<8} {'SERVICE':<14} {'SEV':<10} NOTE")
    print(f"  {'─'*60}")
    for f in sorted(report["findings"], key=lambda x: x["port"]):
        icon = SEVERITY_ICON.get(f["severity"], "⚪")
        print(f"  {f['port']:<8} {f['service']:<14} "
              f"{icon} {f['severity']:<8} {f['note']}")
    print()


def main():
    parser = argparse.ArgumentParser(prog="portsentinel",
                                     description="Network Port Scanner")
    parser.add_argument("host", help="Target hostname or IP")
    parser.add_argument("--ports", default="1-1024",
                        help="Port range e.g. 1-65535 (default: 1-1024)")
    parser.add_argument("--timeout", type=float, default=1.0,
                        help="Connection timeout in seconds")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args()

    print(BANNER)
    ports = parse_ports(args.ports)
    print(f"  Scanning {args.host} ports {ports.start}-{ports.stop - 1}…\n")

    try:
        ip = socket.gethostbyname(args.host)
        print(f"  Resolved: {args.host} → {ip}")
    except socket.gaierror:
        print(f"  ❌ Cannot resolve host: {args.host}")
        sys.exit(1)

    open_ports = asyncio.run(scan(args.host, ports, args.timeout))
    report = build_report(args.host, open_ports)

    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print_report(report)


if __name__ == "__main__":
    main()
