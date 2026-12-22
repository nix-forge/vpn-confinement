---
title: Measure performance
description: A repeatable local WireGuard and nftables benchmark
---

The project includes an opt-in benchmark VM:

```bash
nix build .#vpn-benchmark --out-link result-benchmark
nix build .#vpn-benchmark-sustained  # 30-second samples, 32 parallel TCP streams
```

`result-benchmark/benchmark.json` records raw iperf3 output, kernel version,
whole-guest CPU use from `/proc/stat`, ping latency under load, TCP throughput
with one and four streams, and UDP at 100 Mbit/s. Each workload runs three
times, alternating the two modes; a short sample lasts three seconds.

Both modes use the same WireGuard peer and namespace inside a disposable VM. One
has the module's nftables policy; the other removes it. Neither has a host link.
The benchmark never changes your host firewall or contacts an external VPN.

This measures the incremental firewall cost in a synthetic local tunnel, not a
commercial VPN, storage, the service sandbox or an Internet torrent swarm.
Whole-guest CPU includes the local peer, so it does not isolate the client's
encryption cost.

## Latest local run

Two-vCPU, 1 GiB KVM guest, Linux 6.18.48, peer and client in the same VM.
Median receiver throughput across three samples:

| Workload | Without policy, Mbit/s | With policy, Mbit/s |
| --- | --- | --- |
| TCP, one stream | 724.7 | 704.3 |
| TCP, four streams | 722.0 | 712.5 |
| UDP, 100 Mbit/s offered | 100.0 | 100.0 |

Median whole-guest CPU use was 98.7% for both TCP modes, so the guest was
CPU-bound; UDP used 44.6% without policy and 43.8% with it. The differences are
within run-to-run variation of short samples. Earlier runs are in the git
history.

## Measuring a deployment

Compare equivalent runs against a server you control. Record CPU model, kernel,
architecture, tunnel MTU, number of streams, CPU use, packet loss and latency,
and include a sustained transfer and many concurrent connections. The default
WireGuard MTU may need lowering on a smaller uplink; fix path-MTU problems before
raising connection limits or adding kernel tuning. Flowtable offload and
per-packet logging are not enabled.
