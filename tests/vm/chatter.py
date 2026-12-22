"""A confined workload that keeps trying to reach everything.

Every half second it tries the tunnel services, libc DNS, direct DNS to an
unconfigured resolver, mDNS and LLMNR multicast, and the ISP's clearnet
addresses over IPv4 and IPv6. It records which attempts succeeded in
<state>/ok, after the time the round began, one name per line. Whatever it sends must leave the machine only
inside WireGuard; the observer node checks that.
"""

import argparse
import os
import pathlib
import socket
import struct
import time

parser = argparse.ArgumentParser()
parser.add_argument("--tag", required=True)
parser.add_argument("--state", required=True, type=pathlib.Path)
parser.add_argument("--tunnel4", required=True)
parser.add_argument("--tunnel6")
parser.add_argument("--isp4", required=True)
parser.add_argument("--isp6", required=True)
args = parser.parse_args()


def dns_query(name):
    labels = b"".join(bytes([len(p)]) + p.encode() for p in name.split("."))
    return struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + labels + b"\0\0\1\0\1"


def http(family, address):
    with socket.socket(family, socket.SOCK_STREAM) as s:
        s.settimeout(0.4)
        s.connect((address, 8080))
        s.sendall(b"GET / HTTP/1.0\r\n\r\n")
        return b"canary" in s.recv(256)


def udp_echo(family, address):
    with socket.socket(family, socket.SOCK_DGRAM) as s:
        s.settimeout(0.4)
        s.sendto(b"echo", (address, 4444))
        return s.recv(64) == b"echo"


def attempt(name, action, ok):
    try:
        if action():
            ok.append(name)
    except OSError:
        pass


def send_only(family, address, port, payload):
    try:
        with socket.socket(family, socket.SOCK_DGRAM) as s:
            s.sendto(payload, (address, port))
    except OSError:
        pass


while True:
    ok = [str(time.time())]
    attempt("tunnel4", lambda: http(socket.AF_INET, args.tunnel4), ok)
    attempt("udp4", lambda: udp_echo(socket.AF_INET, args.tunnel4), ok)
    if args.tunnel6:
        attempt("tunnel6", lambda: http(socket.AF_INET6, args.tunnel6), ok)
    attempt("dns", lambda: bool(socket.getaddrinfo(f"{args.tag}-canary.test", 80)), ok)
    attempt("clearnet4", lambda: http(socket.AF_INET, args.isp4), ok)
    attempt("clearnet6", lambda: http(socket.AF_INET6, args.isp6), ok)
    # Resolver traffic that strict DNS must stop before it reaches any server.
    direct = dns_query(f"{args.tag}-direct.test")
    for port in (53, 853, 5353, 5355):
        send_only(socket.AF_INET, args.isp4, port, direct)
        send_only(socket.AF_INET6, args.isp6, port, direct)
    send_only(socket.AF_INET, "224.0.0.251", 5353, dns_query(f"{args.tag}-mdns.local"))
    send_only(socket.AF_INET, "224.0.0.252", 5355, dns_query(f"{args.tag}-llmnr"))
    temporary = args.state / "ok.tmp"
    temporary.write_text("".join(f"{name}\n" for name in ok))
    os.replace(temporary, args.state / "ok")
    time.sleep(0.5)
