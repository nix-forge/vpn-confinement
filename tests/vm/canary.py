"""Answer HTTP on TCP 8080 with "canary" and echo UDP 4444, IPv4 and IPv6."""

import socket
import threading


def udp_echo():
    with socket.socket(socket.AF_INET6, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
        s.bind(("::", 4444))
        while True:
            data, peer = s.recvfrom(4096)
            s.sendto(data, peer)


threading.Thread(target=udp_echo, daemon=True).start()
with socket.socket(socket.AF_INET6, socket.SOCK_STREAM) as server:
    server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind(("::", 8080))
    server.listen()
    while True:
        conn, peer = server.accept()
        with conn:
            conn.settimeout(2)
            try:
                conn.recv(1024)
                conn.sendall(b"HTTP/1.0 200 OK\r\n\r\ncanary\n")
            except OSError:
                pass
