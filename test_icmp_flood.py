from detector import detect_icmp_flood

print("Simulating ICMP Flood Attack...\n")

attacker_ip = "192.168.1.60"

for i in range(60):
    detect_icmp_flood(attacker_ip)

print("\nTest Completed")