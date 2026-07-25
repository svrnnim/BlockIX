from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP, ICMP
from datetime import datetime
from config import PROTOCOLS
from detector import detect_port_scan, detect_syn_flood, detect_icmp_flood


packet_count = 0


def capture_packet(packet):

    global packet_count
    packet_count += 1

    print("\n" + "=" * 60)
    print(f"Packet #{packet_count}")
    print("=" * 60)

    print(f"Time: {datetime.now().strftime('%H:%M:%S')}")


    if IP in packet:

        print(f"Source IP       : {packet[IP].src}")
        print(f"Destination IP  : {packet[IP].dst}")

        protocol = PROTOCOLS.get(packet[IP].proto, "Unknown")
        print(f"Protocol        : {protocol}")


        if TCP in packet:

            print("Transport       : TCP")
            print(f"Source Port     : {packet[TCP].sport}")
            print(f"Destination Port: {packet[TCP].dport}")


            # Port Scan Detection
            detect_port_scan(
                packet[IP].src,
                packet[TCP].dport
            )


            # SYN Flood Detection
            if packet[TCP].flags == "S":

                detect_syn_flood(
                    packet[IP].src
                )



        elif UDP in packet:

            print("Transport       : UDP")
            print(f"Source Port     : {packet[UDP].sport}")
            print(f"Destination Port: {packet[UDP].dport}")



        elif ICMP in packet:

            print("Transport       : ICMP")


            # ICMP Flood Detection
            detect_icmp_flood(
                packet[IP].src
            )



    else:

        print("Non-IP Packet")


    print("=" * 60)



def start_sniffing():

    print("Network IDS Started...")
    print("Monitoring network traffic...")
    print("Press Ctrl + C to stop.\n")


    sniff(
        prn=capture_packet,
        store=False
    )



if __name__ == "__main__":

    start_sniffing()