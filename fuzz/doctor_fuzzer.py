"""Fuzz the doctor's process-root path resolver.

The doctor reads /etc/resolv.conf of each confined process through
/proc/<pid>/root to prove the namespace resolver is bound there. A symlink in
that root must never resolve to a file outside it, or the DNS check could pass
for a process that sees another file.
"""

import importlib.util
import os
import sys
import tempfile
from pathlib import Path

import atheris

SCRIPT = Path(__file__).resolve().parents[1] / "modules/vpn-confinement/doctor.py"
with atheris.instrument_imports():
    spec = importlib.util.spec_from_file_location("vpn_doctor", SCRIPT)
    assert spec is not None and spec.loader is not None
    doctor = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(doctor)
    atheris.instrument_func(doctor.rooted_stat)

# Path components the input combines into lookups and symlink targets.
PARTS = ["", ".", "..", "d", "f", "l0", "l1", "l2", "missing"]
LINKS = ["l0", "l1", "d/l2"]
# The same tree inside and outside the root, so any escape finds a file.
BASE = tempfile.mkdtemp(prefix="vpn-doctor-fuzz-")
ROOT = BASE + "/root"
for top in (BASE, ROOT):
    os.makedirs(top + "/d", exist_ok=True)
    Path(top, "f").touch()
    Path(top, "d/f").touch()
for name in LINKS:
    Path(BASE, name).touch()
INSIDE = {(s.st_dev, s.st_ino) for s in map(os.lstat, (ROOT, ROOT + "/d", ROOT + "/f", ROOT + "/d/f"))}


def path(provider, absolute):
    count = provider.ConsumeIntInRange(1, 4)
    parts = [PARTS[provider.ConsumeIntInRange(0, len(PARTS) - 1)] for _ in range(count)]
    return "/" * absolute + ("/".join(parts) or ".")


@atheris.instrument_func
def test_one_input(data: bytes) -> None:
    provider = atheris.FuzzedDataProvider(data)
    for link in LINKS:
        target = Path(ROOT, link)
        target.unlink(missing_ok=True)
        target.symlink_to(path(provider, provider.ConsumeBool()))
    info = doctor.rooted_stat(ROOT, path(provider, True))
    assert info is None or (info.st_dev, info.st_ino) in INSIDE, "resolved outside the process root"


if __name__ == "__main__":
    atheris.Setup(sys.argv, test_one_input)
    atheris.Fuzz()
