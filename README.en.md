# linux-audit

**English** | [Русский](README.md)

Small Python script for quick checks of basic Linux security settings.

It does not fix anything, only reports potential issues.

## What it checks

- SSH config (root login, password auth, X11 forwarding)
- accounts with UID 0
- basic shadow file issues
- sudo/wheel members
- listening ports
- world-writable files in temp directories
- firewall status (ufw/iptables)

## Usage

```bash
python3 audit.py
```

Save report as JSON:

```bash
python3 audit.py --json report.json
```

## Notes

- Some checks need root privileges to read `/etc/shadow` or firewall rules.
- Tested on Ubuntu/Debian-based systems.
- This is a lab/portfolio project, not a full compliance scanner.
