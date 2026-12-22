"""Classify every packet the client sent on the uplink and inside the tunnel.

Uplink (Ethernet capture on the ISP side): every frame from the client's MAC
must belong to an allowed class. Anything else is reported as a leak.

Tunnel (raw IP capture on the WireGuard server): resolver traffic from the
client namespaces may only go to the configured tunnel DNS servers on port 53.

Prints a JSON summary; the test script asserts on it.
"""

import argparse
import collections
import json
import socket
import struct

RESOLVER_PORTS = {53, 853, 5353, 5355}
ETHERNET, RAW_LINKTYPES = 1, {12, 14, 101, 228, 229}


def frames(path):
    with open(path, "rb") as f:
        header = f.read(24)
        endian = "<" if header[:4] in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
        linktype = struct.unpack(endian + "I", header[20:24])[0]
        while record := f.read(16):
            length = struct.unpack(endian + "IIII", record)[2]
            yield linktype, f.read(length)


def ip_fields(packet):
    """(version, protocol, source, destination, l4 payload) of an IP packet."""
    if packet[0] >> 4 == 4:
        start = (packet[0] & 15) * 4
        return (
            4,
            packet[9],
            socket.inet_ntop(socket.AF_INET, packet[12:16]),
            socket.inet_ntop(socket.AF_INET, packet[16:20]),
            packet[start:],
        )
    protocol, offset = packet[6], 40
    while protocol in (0, 43, 60):  # hop-by-hop, routing, destination options
        protocol, offset = packet[offset], offset + (packet[offset + 1] + 1) * 8
    return (
        6,
        protocol,
        socket.inet_ntop(socket.AF_INET6, packet[8:24]),
        socket.inet_ntop(socket.AF_INET6, packet[24:40]),
        packet[offset:],
    )


def ports(payload):
    return struct.unpack("!HH", payload[:4])


def uplink_class(frame, args):
    """Allowed class of a client frame, or a description starting with LEAK."""
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype == 0x0806:
        return "arp"  # address resolution for the WireGuard endpoint and gateway
    if ethertype not in (0x0800, 0x86DD):
        return f"LEAK ethertype {ethertype:#06x}"
    version, protocol, _, destination, payload = ip_fields(frame[14:])
    if destination in args.controls:
        return f"control{version}-{'udp' if protocol == 17 else 'tcp' if protocol == 6 else protocol}"
    if version == 4 and destination == args.endpoint:
        if protocol == 17 and ports(payload)[1] == args.port:
            return "wireguard"
        # The host kernel answering WireGuard packets for a removed tunnel:
        # destination unreachable quoting UDP from the endpoint's port.
        if protocol == 1 and payload[0] == 3:
            quoted = payload[8:]
            _, quoted_protocol, quoted_source, _, quoted_payload = ip_fields(quoted)
            if quoted_protocol == 17 and quoted_source == args.endpoint and ports(quoted_payload)[0] == args.port:
                return "wireguard-unreachable"
    if version == 6 and protocol == 58 and payload[0] in (133, 135, 136, 143):
        # Router solicitation, neighbor discovery and MLDv2 reports of the
        # host's own uplink addresses: link-local control, no payload data.
        return f"icmpv6-{payload[0]}"
    return f"LEAK ipv{version} protocol {protocol} to {destination}"


def tunnel_class(packet, args):
    version, protocol, source, destination, payload = ip_fields(packet)
    if source not in args.tunnel_clients or protocol not in (6, 17):
        return None
    port = ports(payload)[1]
    if port not in RESOLVER_PORTS:
        return None
    if port == 53 and destination in args.tunnel_dns:
        return "dns-to-tunnel-server"
    return f"LEAK resolver traffic {source} -> [{destination}]:{port}"


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--uplink", required=True)
    parser.add_argument("--tunnel", required=True)
    parser.add_argument("--client-mac", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--controls", nargs="+", required=True)
    parser.add_argument("--tunnel-dns", nargs="+", required=True)
    parser.add_argument("--tunnel-clients", nargs="+", required=True)
    args = parser.parse_args()

    mac = bytes.fromhex(args.client_mac.replace(":", ""))
    uplink, tunnel = collections.Counter(), collections.Counter()
    for linktype, frame in frames(args.uplink):
        if linktype == ETHERNET and frame[6:12] == mac:
            uplink[uplink_class(frame, args)] += 1
    for linktype, packet in frames(args.tunnel):
        if linktype in RAW_LINKTYPES:
            kind = tunnel_class(packet, args)
            if kind:
                tunnel[kind] += 1
    print(
        json.dumps(
            {
                "uplink": dict(uplink),
                "tunnel": dict(tunnel),
                "leaks": sorted(k for k in list(uplink) + list(tunnel) if k.startswith("LEAK")),
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
