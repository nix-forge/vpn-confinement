"""Send one UDP datagram and print the answer: address, port, source port, text."""

import socket
import sys

address, port, source, text = sys.argv[1:]
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(3)
    s.bind(("", int(source)))
    # Connected: an answer from another address or port is not delivered.
    s.connect((address, int(port)))
    s.send(text.encode())
    print(s.recv(2048).decode())
