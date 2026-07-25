import subprocess
import platform
import os
import json

blocked_ips = set()
BLOCKED_FILE = os.path.join(os.path.dirname(__file__), "blocked_ips.json")


def _load_blocked_ips():
    global blocked_ips
    try:
        if os.path.exists(BLOCKED_FILE):
            with open(BLOCKED_FILE, "r") as f:
                data = json.load(f)
                blocked_ips = set(data)
    except Exception as e:
        print(f"Failed to load blocked IPs: {e}")


def _save_blocked_ips():
    try:
        with open(BLOCKED_FILE, "w") as f:
            json.dump(list(blocked_ips), f)
    except Exception as e:
        print(f"Failed to save blocked IPs: {e}")


def block_ip(ip):
    if ip in blocked_ips:
        return False

    print("\n IPS ACTION")
    print(f"Blocking IP: {ip}")

    system = platform.system()
    try:
        if system == "Windows":
            rule_name = f"IDPS_Block_{ip}"
            subprocess.run(
                [
                    "netsh", "advfirewall", "firewall", "add", "rule",
                    f"name={rule_name}",
                    "dir=in", "action=block",
                    f"remoteip={ip}"
                ],
                check=True, capture_output=True, text=True
            )
        elif system == "Linux":
            subprocess.run(
                ["sudo", "iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                check=True, capture_output=True, text=True
            )
        else:
            print(f"Unsupported OS for firewall changes: {system}")
            return False

        blocked_ips.add(ip)
        _save_blocked_ips()
        print(f"Firewall rule added for {ip}")
        return True
    except subprocess.CalledProcessError as e:
        stderr = getattr(e, 'stderr', None)
        print(f"Failed to add firewall rule: {e}")
        if stderr:
            print(stderr)
        return False


def unblock_ip(ip):
    if ip not in blocked_ips:
        return False

    system = platform.system()
    try:
        if system == "Windows":
            rule_name = f"IDPS_Block_{ip}"
            subprocess.run(
                ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
                check=True, capture_output=True, text=True
            )
        elif system == "Linux":
            subprocess.run(
                ["sudo", "iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"],
                check=True, capture_output=True, text=True
            )
        else:
            print(f"Unsupported OS for firewall changes: {system}")
            return False

        blocked_ips.discard(ip)
        _save_blocked_ips()
        print(f"Firewall rule removed for {ip}")
        return True
    except subprocess.CalledProcessError as e:
        stderr = getattr(e, 'stderr', None)
        print(f"Failed to remove firewall rule: {e}")
        if stderr:
            print(stderr)
        return False


def is_blocked(ip):
    return ip in blocked_ips


def get_blocked_ips():
    # Always load the latest data from file to ensure we have current state
    _load_blocked_ips()
    return list(blocked_ips)


# Load persisted blocked IPs at import time
_load_blocked_ips()