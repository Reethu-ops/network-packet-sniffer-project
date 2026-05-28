from scapy.all import sniff, IP
from datetime import datetime

packet_count = 0

def process_packet(packet):
    global packet_count
    packet_count += 1

    print("\n======================")
    print(f"Packet Number: {packet_count}")
    print(f"Time: {datetime.now()}")

    if packet.haslayer(IP):

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst
        protocol = packet[IP].proto

        print(f"Source IP: {source_ip}")
        print(f"Destination IP: {destination_ip}")
        print(f"Protocol: {protocol}")

        with open("output/logs.txt", "a") as file:
            file.write(
                f"{datetime.now()} | "
                f"{source_ip} -> {destination_ip} | "
                f"Protocol: {protocol}\n"
            )

print("Starting Packet Sniffer...")
print("Press CTRL + C to stop.\n")

sniff(prn=process_packet, store=False)