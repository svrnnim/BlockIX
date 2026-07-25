from detector import detect_port_scan

print("Simulating Port Scan...\n")

attacker = "192.168.1.100"

ports = [
    21,
    22,
    23,
    25,
    53,
    80,
    110,
    135,
    139,
    443
]

for port in ports:
    detect_port_scan(attacker, port)