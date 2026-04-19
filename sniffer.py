from scapy.all import rdpcap, IP, TCP, UDP, ICMP, Raw

def get_protocol_name(packet):
    if packet.haslayer(TCP):
        return "TCP"
    elif packet.haslayer(UDP):
        return "UDP"
    elif packet.haslayer(ICMP):
        return "ICMP"
    else:
        return "Other"

def analyze_pcap(file_name):
    try:
        packets = rdpcap(file_name)
        print(f"Total packets found: {len(packets)}\n")

        for i, packet in enumerate(packets, start=1):
            print(f"Packet #{i}")

            if packet.haslayer(IP):
                src_ip = packet[IP].src
                dst_ip = packet[IP].dst
                protocol = get_protocol_name(packet)

                print(f"Source IP      : {src_ip}")
                print(f"Destination IP : {dst_ip}")
                print(f"Protocol       : {protocol}")

                if packet.haslayer(TCP):
                    print(f"Source Port    : {packet[TCP].sport}")
                    print(f"Destination Port: {packet[TCP].dport}")
                elif packet.haslayer(UDP):
                    print(f"Source Port    : {packet[UDP].sport}")
                    print(f"Destination Port: {packet[UDP].dport}")

                if packet.haslayer(Raw):
                    payload = packet[Raw].load
                    try:
                        print(f"Payload        : {payload.decode(errors='ignore')}")
                    except:
                        print(f"Payload        : {payload}")
                else:
                    print("Payload        : No payload")
            else:
                print("This packet does not contain an IP layer.")

            print("-" * 50)

    except FileNotFoundError:
        print("Error: PCAP file not found.")
    except Exception as e:
        print("An error occurred:", e)

if __name__ == "__main__":
    file_name = "capture.pcap"
    analyze_pcap(file_name)