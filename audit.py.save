#!/usr/bin/env python3

import argparse
import json
import os
import pwd
import shutil
import socket
import subprocess
from datetime import datetime


def run(cmd):
    try:
        r = subprocess.run(cmd, shell=True, text=True, capture_output=True, timeout=10)
        return r.stdout.strip()
    except Exception:
        return ""


def check_ssh():
    path = "/etc/ssh/sshd_config"
    result = {"name": "ssh_config", "status": "ok", "issues": []}
    if not os.path.exists(path):
        result["status"] = "unknown"
        result["issues"].append("sshd_config not found")
        return result

    with open(path, "r", errors="ignore") as f:
        lines = []
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            lines.append(line.lower())

    config = {}
    for line in lines:
        parts = line.split(None, 1)
        if len(parts) == 2:
            config[parts[0]] = parts[1]

    if config.get("permitrootlogin", "unknown") in ("yes", "without-password"):
        result["issues"].append(f"PermitRootLogin is {config.get('permitrootlogin')}")
    if config.get("passwordauthentication", "unknown") == "yes":
        result["issues"].append("PasswordAuthentication is enabled")
    if config.get("x11forwarding", "unknown") == "yes":
        result["issues"].append("X11Forwarding is enabled")

    if result["issues"]:
        result["status"] = "warn"
    return result


def check_uid0():
    result = {"name": "uid0_accounts", "status": "ok", "issues": []}
    users = []
    for u in pwd.getpwall():
        if u.pw_uid == 0:
            users.append(u.pw_name)
    if users != ["root"]:
        result["status"] = "warn"
        result["issues"].append("UID 0 accounts: " + ", ".join(users))
    return result


def check_empty_passwords():
    result = {"name": "empty_passwords", "status": "ok", "issues": []}
    shadow = "/etc/shadow"
    if not os.path.exists(shadow):
        result["status"] = "unknown"
        result["issues"].append("shadow file not readable")
        return result
    try:
        with open(shadow, "r", errors="ignore") as f:
            for line in f:
                parts = line.strip().split(":")
                if len(parts) > 1 and parts[1] in ("", "!!", "*"):
                    continue
                if len(parts) > 1 and len(parts[1]) < 2 and parts[0] not in ("root",):
                    result["issues"].append(f"{parts[0]} has suspicious password field")
    except PermissionError:
        result["status"] = "unknown"
        result["issues"].append("permission denied reading shadow")
    if result["issues"]:
        result["status"] = "warn"
    return result


def check_sudo_users():
    result = {"name": "sudo_access", "status": "ok", "issues": []}
    out = run("getent group sudo wheel")
    members = []
    for line in out.splitlines():
        parts = line.split(":")
        if len(parts) == 4 and parts[3].strip():
            members.extend([m.strip() for m in parts[3].split(",") if m.strip()])
    members = sorted(set(members))
    result["issues"].append("sudo/wheel members: " + (", ".join(members) if members else "none found"))
    return result


def check_open_ports():
    result = {"name": "listening_ports", "status": "ok", "issues": []}
    if shutil.which("ss"):
        out = run("ss -tulnH")
    else:
        out = run("netstat -tuln 2>/dev/null")
    ports = []
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 5:
            local = parts[4]
            ports.append(local)
    if ports:
        result["issues"].append(f"{len(ports)} listening sockets")
        for p in ports[:15]:
            result["issues"].append("listen: " + p)
        if len(ports) > 15:
            result["issues"].append(f"... and {len(ports) - 15} more")
    else:
        result["issues"].append("no listening sockets found or insufficient permissions")
    return result


def check_world_writable():
    result = {"name": "world_writable", "status": "ok", "issues": []}
    dirs = ["/tmp", "/var/tmp", "/dev/shm"]
    found = []
    for d in dirs:
        if not os.path.isdir(d):
            continue
        for name in os.listdir(d):
            path = os.path.join(d, name)
            try:
                st = os.lstat(path)
            except Exception:
                continue
            if os.path.isfile(path) and (st.st_mode & 0o002):
                found.append(path)
    if found:
        result["status"] = "warn"
        result["issues"].append(f"world-writable files: {len(found)}")
        for p in found[:10]:
            result["issues"].append(p)
    else:
        result["issues"].append("no world-writable regular files found in temp dirs")
    return result


def check_firewall():
    result = {"name": "firewall", "status": "ok", "issues": []}
    ufw = run("ufw status 2>/dev/null")
    if "status: active" in ufw.lower():
        result["issues"].append("ufw is active")
        return result
    ipt = run("iptables -S 2>/dev/null")
    if ipt and ipt != "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT":
        result["issues"].append("iptables rules detected")
        return result
    result["status"] = "warn"
    result["issues"].append("no active firewall detected (ufw/iptables check)")
    return result


def collect():
    return [
        check_ssh(),
        check_uid0(),
        check_empty_passwords(),
        check_sudo_users(),
        check_open_ports(),
        check_world_writable(),
        check_firewall(),
    ]


def print_report(results, host):
    print(f"host: {host}")
    print(f"date: {datetime.now().isoformat(timespec='seconds')}")
    print("-" * 50)
    for r in results:
        print(f"[{r['status'].upper()}] {r['name']}")
        for issue in r["issues"]:
            print(f"  - {issue}")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--json", dest="json_path")
    args = parser.parse_args()

    host = socket.gethostname()
    results = collect()
    print_report(results, host)

    if args.json_path:
        payload = {
            "host": host,
            "timestamp": datetime.now().isoformat(timespec="seconds"),
            "results": results,
        }
        with open(args.json_path, "w") as f:
            json.dump(payload, f, indent=2)
        print("-" * 50)
        print(f"json report saved to {args.json_path}")


if __name__ == "__main__":
    main()
