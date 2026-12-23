"""Send a UDP datagram with a forged source: source address and port, target address and port.

Needs CAP_NET_RAW, which some service modules grant.
"""

import socket
import struct
import sys

source, source_port, target, target_port = sys.argv[1:]
payload = b"forged"
udp = struct.pack("!4H", int(source_port), int(target_port), 8 + len(payload), 0) + payload
# The kernel fills in the total length, identification and checksum.
header = struct.pack(
    "!BBHHHBBH4s4s", 0x45, 0, 0, 0, 0, 64, socket.IPPROTO_UDP, 0, socket.inet_aton(source), socket.inet_aton(target)
)
with socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_RAW) as s:
    try:
        s.sendto(header + udp, (target, 0))
    except PermissionError:
        print("blocked")  # The output policy reports its drop as EPERM.
