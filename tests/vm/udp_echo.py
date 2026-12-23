"""Echo UDP datagrams on each given port.

"also <port>" first sends to that other port of the client, from the same
socket: a flow the client did not open, which the firewall must drop.
"""

import selectors
import socket
import sys

selector = selectors.DefaultSelector()
for port in map(int, sys.argv[1:]):
    listener = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    listener.bind(("0.0.0.0", port))
    selector.register(listener, selectors.EVENT_READ)

while True:
    for key, _ in selector.select():
        data, client = key.fileobj.recvfrom(2048)
        for target in [(client[0], int(data.split()[1]))] if data.startswith(b"also ") else []:
            try:
                key.fileobj.sendto(b"unasked", target)
            except OSError:
                pass  # The output policy reports its drop as EPERM.
        key.fileobj.sendto(data, client)
