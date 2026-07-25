from collections import defaultdict
from datetime import datetime
import time

from log import log_alert
from ips import block_ip

# For dectecting
Port_Slimit = 15
Port_Scanner = 15

SYN_Min_Value = 20
SYN_WINDOW = 5

ICMP_LIMIT = 50
ICMP_WINDOW = 5

# for Runtime data
port_activity = defaultdict(dict)
syn_activity = defaultdict(list)
icmp_activity = defaultdict(list)


def detect_port_scan(src_ip, dst_port):
    now = time.time()

    port_activity[src_ip][dst_port] = now

    recent_ports = [
        port
        for port, timestamp in port_activity[src_ip].items()
        if now - timestamp <= Port_Scanner
    ]

    if len(recent_ports) >= Port_Slimit:
        raise_alert(
            "Checking for possible port scans",
            src_ip,
            f"{len(recent_ports)} are different ports accessed within {Port_Scanner} seconds"
        )

        port_activity[src_ip].clear()


def detect_syn_flood(src_ip):
    now = time.time()

    syn_activity[src_ip].append(now)

    syn_activity[src_ip] = [
        t for t in syn_activity[src_ip]
        if now - t <= SYN_WINDOW
    ]

    if len(syn_activity[src_ip]) >= SYN_Min_Value:
        raise_alert(
            "There is a possible SYN flood",
            src_ip,
            f"{len(syn_activity[src_ip])} SYN packets in {SYN_WINDOW} seconds"
        )

        syn_activity[src_ip].clear()


def detect_icmp_flood(src_ip):
    now = time.time()

    icmp_activity[src_ip].append(now)

    icmp_activity[src_ip] = [
        t for t in icmp_activity[src_ip]
        if now - t <= ICMP_WINDOW
    ]

    if len(icmp_activity[src_ip]) >= ICMP_LIMIT:
        raise_alert(
            "There is a possible ICMP flood",
            src_ip,
            f"{len(icmp_activity[src_ip])} ICMP packets in {ICMP_WINDOW} seconds"
        )

        icmp_activity[src_ip].clear()


def raise_alert(attack_type, src_ip, details):
    print("\n" + "=" * 60)
    print("INTRUSION ALERT FOR POSSIBLE ATTACK")
    print("=" * 60)
    print(f"Attack Type : {attack_type}")
    print(f"Source IP   : {src_ip}")
    print(f"Details     : {details}")
    print(f"Time        : {datetime.now().strftime('%H:%M:%S')}")
    print("=" * 60)

    log_alert(attack_type, src_ip, details)
    block_ip(src_ip)