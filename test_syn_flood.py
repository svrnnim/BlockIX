from detector import detect_syn_flood

print("Simulating SYN Flood Attack...\n")

attacker_ip = "192.168.1.50"

for i in range(25):
    detect_syn_flood(attacker_ip)

print("\nTest Completed")