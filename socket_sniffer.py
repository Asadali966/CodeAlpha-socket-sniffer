import socket
import struct
import os

# 1. Get the local IP address of your machine
# Windows raw sockets need to bind to a specific interface IP
host = socket.gethostbyname(socket.gethostname())

# 2. Create a raw socket (Windows uses AF_INET for raw sockets)
try:
    # On Windows, we use AF_INET + SOCK_RAW + IPPROTO_IP
    sniffer = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_IP)
    sniffer.bind((host, 0))
    
    # Include IP headers in the capture
    sniffer.setsockopt(socket.IPPROTO_IP, socket.IP_HDRINCL, 1)
    
    # Enable Promiscuous Mode (This is the Windows-specific "magic" part)
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_ON)
    
except Exception as e:
    print(f"Error: {e}")
    print("\n[!] CRITICAL: Run this script in an ADMINISTRATOR Command Prompt.")
    exit()

print(f"Socket-based packet sniffer started on {host}...")
print("Press Ctrl + C to stop.\n")

def parse_ip_header(data):
    # Unpack the first 20 bytes of the IP header
    # ! = Big-endian, B = 1 byte, H = 2 bytes, 4s = 4-byte string
    ip_header = struct.unpack('!BBHHHBBH4s4s', data[:20])
    
    version_ihl = ip_header[0]
    version = version_ihl >> 4
    ihl = (version_ihl & 0xF) * 4  # Header length
    
    ttl = ip_header[5]
    protocol = ip_header[6]
    src_addr = socket.inet_ntoa(ip_header[8])
    dst_addr = socket.inet_ntoa(ip_header[9])
    
    return ihl, ttl, protocol, src_addr, dst_addr, data[ihl:]

packet_count = 0

try:
    while True:
        raw_data, addr = sniffer.recvfrom(65535)
        packet_count += 1

        # Parse the IP Header
        header_len, ttl, proto, src, dst, payload = parse_ip_header(raw_data)

        print(f"\n===== Packet #{packet_count} =====")
        print(f"IP Packet: {src} -> {dst}")
        print(f"  Protocol: {proto} | TTL: {ttl}")

        # TCP (Protocol 6)
        if proto == 6:
            src_port, dst_port = struct.unpack('!HH', payload[:4])
            print(f"  [TCP] Port: {src_port} -> {dst_port}")
        
        # UDP (Protocol 17)
        elif proto == 17:
            src_port, dst_port = struct.unpack('!HH', payload[:4])
            print(f"  [UDP] Port: {src_port} -> {dst_port}")

except KeyboardInterrupt:
    # Turn off promiscuous mode before exiting
    sniffer.ioctl(socket.SIO_RCVALL, socket.RCVALL_OFF)
    print("\nSniffer stopped.")