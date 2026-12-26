# 🌐 PortSentinel

**Async Network Port Scanner & Security Auditor**

Scans open ports and flags dangerous services with security notes.

## Usage

```bash
# Scan common ports (1-1024)
python portsentinel.py example.com

# Full scan
python portsentinel.py 192.168.1.1 --ports 1-65535

# JSON output
python portsentinel.py example.com --json
```

## What it flags

| Port | Service | Risk |
|------|---------|------|
| 23 | Telnet | 🔴 Critical — plaintext |
| 445 | SMB | 🔴 Critical — WannaCry |
| 3306 | MySQL | 🔴 Critical — DB exposed |
| 3389 | RDP | 🔴 Critical — BlueKeep |
| 6379 | Redis | 🔴 Critical — no auth |
| 27017 | MongoDB | 🔴 Critical — data breach |

> ⚠️ Only scan hosts you own or have written permission to scan.
