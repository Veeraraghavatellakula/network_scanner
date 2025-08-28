from scapy.all import ARP, Ether, srp
import csv

def scan_network(ip_range):
    # Create ARP request packet
    arp = ARP(pdst=ip_range)
    ether = Ether(dst="ff:ff:ff:ff:ff:ff")  # Broadcast
    packet = ether / arp

    print(f"\n[*] Scanning network: {ip_range}...\n")

    result = srp(packet, timeout=2, verbose=0)[0]

    devices = []
    for sent, received in result:
        devices.append({
            "ip": received.psrc,
            "mac": received.hwsrc
        })

    # Print results
    print("IP Address\t\tMAC Address")
    print("-" * 40)
    for device in devices:
        print(f"{device['ip']}\t\t{device['mac']}")
    
    print(f"\n[*] {len(devices)} device(s) found.\n")

# Change this to your network range (example: 192.168.1.0/24)
target_range = "192.168.0.0/23"

scan_network(target_range)
    
 

