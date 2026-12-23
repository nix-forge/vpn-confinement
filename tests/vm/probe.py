"""Report what a confined service can see and reach, twice a second.

Writes <state>/report.json: process credentials, which host IPC endpoints
connect, which other processes /proc shows, and whether the tunnel and its
resolver work. The socket checks repeat every round, so host daemons that
recreate their sockets while the probe runs are caught. It logs once to stdout
and syslog and reports readiness, so the test sees the sockets services need
still work.
"""

import json
import os
import pathlib
import pwd
import shutil
import socket
import subprocess
import sys
import syslog
import time

state, tunnel = pathlib.Path(sys.argv[1]), sys.argv[2]


def connects(path):
    try:
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as s:
            s.connect(path)
        return True
    except OSError:
        return False


def packet_socket():
    try:
        socket.socket(socket.AF_PACKET, socket.SOCK_RAW).close()
        return True
    except OSError:
        return False


def user_name():
    try:
        return pwd.getpwuid(os.getuid()).pw_name
    except KeyError:
        return None


def systemd_run():
    tool = shutil.which("systemd-run")
    if tool is None:
        return None
    try:
        result = subprocess.run([tool, "--wait", "--quiet", "true"], capture_output=True, timeout=20)
    except subprocess.TimeoutExpired:
        return False
    return result.returncode == 0


def tunnel_http():
    try:
        with socket.create_connection((tunnel, 8080), timeout=1) as s:
            s.sendall(b"GET / HTTP/1.0\r\n\r\n")
            return b"canary" in s.recv(256)
    except OSError:
        return False


def resolve(name):
    try:
        return sorted({a[4][0] for a in socket.getaddrinfo(name, 80, socket.AF_INET)})
    except OSError:
        return []


def notify_ready():
    path = os.environ.get("NOTIFY_SOCKET")
    if path:
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as s:
            s.connect("\0" + path[1:] if path.startswith("@") else path)
            s.sendall(b"READY=1")


status = dict(
    line.split(":\t", 1) for line in pathlib.Path("/proc/self/status").read_text().splitlines() if ":\t" in line
)
static = {
    "uid": os.getuid(),
    "user": user_name(),
    "noNewPrivs": status["NoNewPrivs"].strip(),
    "capEff": status["CapEff"].strip(),
    "capBnd": status["CapBnd"].strip(),
    "packetSocket": packet_socket(),
    "otherProcesses": [p for p in os.listdir("/proc") if p.isdigit() and int(p) != os.getpid()],
    "systemdRun": systemd_run(),
}


def host_ipc():
    return {
        "serviceManager": connects("/run/systemd/private"),
        "systemBus": connects("/run/dbus/system_bus_socket"),
        "nscd": connects("/run/nscd/socket"),
        "resolvedVarlink": connects("/run/systemd/resolve/io.systemd.Resolve"),
        "nixDaemon": connects("/nix/var/nix/daemon-socket/socket"),
        "systemdReport": pathlib.Path("/run/systemd/report").exists(),
        "userManager": connects(f"/run/user/{os.getuid()}/systemd/private"),
        "containerEngine": connects("/run/docker.sock"),
    }


print("probe-stdout", flush=True)
syslog.syslog("probe-syslog")
notify_ready()
while True:
    started = time.time()
    report = dict(
        static,
        **host_ipc(),
        tunnel=tunnel_http(),
        resolved=resolve("probe.test"),
        resolvConf=pathlib.Path("/etc/resolv.conf").read_text(),
        time=started,
    )
    (state / "report.tmp").write_text(json.dumps(report))
    os.replace(state / "report.tmp", state / "report.json")
    time.sleep(0.5)
