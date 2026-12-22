<div align="center">
  <img src="logo.png" alt="vpn-confinement logo" width="220" />

  <h1>VPN Confinement</h1>

  <a href="https://www.bestpractices.dev/en/projects/14640/baseline-2">
    <img src="https://www.bestpractices.dev/projects/14640/baseline" alt="OpenSSF Baseline" />
  </a>
  <a href="https://www.bestpractices.dev/en/projects/14640/passing">
    <img src="https://www.bestpractices.dev/projects/14640/badge" alt="OpenSSF Developer Best Practices" />
  </a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/nix-forge/vpn-confinement">
    <img src="https://api.scorecard.dev/projects/github.com/nix-forge/vpn-confinement/badge" alt="OpenSSF Scorecard" />
  </a>

  <div>
    <a href="https://github.com/nix-forge/vpn-confinement/issues">
      <img src="https://img.shields.io/github/issues/nix-forge/vpn-confinement?style=for-the-badge&labelColor=303446&color=f5a97f" alt="Open issues" />
    </a>
    <a href="https://github.com/nix-forge/vpn-confinement/stargazers">
      <img src="https://img.shields.io/github/stars/nix-forge/vpn-confinement?style=for-the-badge&labelColor=303446&color=c6a0f6" alt="GitHub stars" />
    </a>
    <a href="https://github.com/nix-forge/vpn-confinement">
      <img src="https://img.shields.io/github/repo-size/nix-forge/vpn-confinement?style=for-the-badge&labelColor=303446&color=ea999c" alt="Repository size" />
    </a>
    <a href="https://github.com/nix-forge/vpn-confinement/blob/main/LICENSE">
      <img src="https://img.shields.io/static/v1?style=for-the-badge&label=License&message=MIT&labelColor=303446&color=a6da95" alt="MIT license" />
    </a>
    <a href="https://nixos.org">
      <img src="https://img.shields.io/badge/NixOS-unstable-91d7e3?style=for-the-badge&labelColor=303446&logo=nixos&logoColor=white" alt="NixOS unstable" />
    </a>
  </div>
</div>

Fail-closed WireGuard confinement for selected NixOS systemd services.

Each namespace gets its own WireGuard interface, default-drop nftables policy and
DNS configuration. Confined services can reach the Internet only through the
tunnel; other host services keep their normal routes. The project targets NixOS
unstable and the `networking.wireguard.interfaces` backend.

## Quick start

Add the flake input and import `inputs.vpn-confinement.nixosModules.default`:

```nix
inputs.vpn-confinement.url = "github:nix-forge/vpn-confinement";
inputs.vpn-confinement.inputs.nixpkgs.follows = "nixpkgs";
```

Declare a namespace with your provider's values and select a service:

```nix
services.vpnConfinement.namespaces.vpn = {
  dns.servers = [ "10.64.0.1" ];
  wireguard = {
    privateKeyFile = "/var/lib/vpn-confinement/wg.key"; # a string, not a Nix path
    addresses = [ "10.0.0.2/32" ];
    peer = {
      publicKey = "<provider public key>";
      endpoint = "192.0.2.1:51820";
    };
  };
};

systemd.services.my-service.vpn.enable = true;
```

Declaring a namespace enables the module. With exactly one namespace,
`vpn.namespace` defaults to it; with several, set it on each unit. The `peer`
shorthand writes `networking.wireguard.interfaces.wg0` for a single peer. For
several peers, configure that interface directly instead. Confined services must
run as a non-root user.

The [Transmission recipe](https://nix-forge.github.io/vpn-confinement/guides/transmission/)
is a complete example with persistent secrets and an authenticated local Web UI;
[`examples/transmission.nix`](examples/transmission.nix) is covered by a VM test.

Inspect a deployment without sending external requests or reading keys:

```bash
sudo vpn-confinement-doctor
sudo vpn-confinement-doctor vpn --json
```

## Which setting does what

| Setting | Scope | Values | Controls |
| --- | --- | --- | --- |
| `securityProfile` | namespace | `balanced` (default), `highAssurance` | Network policy. `highAssurance` requires a destination allowlist, literal endpoints and file-based keys, and rejects host resolver access. |
| `servicePolicy` | namespace | `profile` (default), `enforced` | Service privilege validation. `enforced` requires `NoNewPrivileges`, no capabilities, verifiable commands and confined sockets, and rejects every per-unit exception. |
| `vpn.hardeningProfile` | unit | `baseline` (default), `strict` | systemd sandbox preset. `strict` is the default under `highAssurance`. It does not change network policy. |

The three settings are independent. A torrent client usually needs `balanced`
(changing peers) and can still use `servicePolicy = "enforced"` and `strict`.

## Security and privacy

Namespace routing and nftables prevent clearnet fallback, including during a VPN
outage or restart. Strict DNS, disabled IPv6, endpoint pinning and rejection of
keys in the Nix store are defaults. An ISP still sees the VPN connection and
traffic patterns: this prevents direct traffic leaks, it does not provide
anonymity. Read the [threat model](site/src/content/docs/threat-model.md) for the
guarantees and the [security exceptions](site/src/content/docs/guides/security-exceptions.md)
for options that weaken them.

`publishToHost.tcp` lets host processes reach a port in the namespace over a veth.
It does not create a localhost listener, reverse proxy or provider port forward.

## Documentation

- [Documentation site](https://nix-forge.github.io/vpn-confinement/)
- [Options reference](https://nix-forge.github.io/vpn-confinement/reference/options-generated/)
- [Architecture](site/src/content/docs/architecture.md)
- [Common deployments](site/src/content/docs/guides/common-deployments.md)
- [Diagnostics](site/src/content/docs/guides/diagnostics.md)

## Development

```bash
nix fmt
nix flake check --show-trace --system x86_64-linux
nix build .#vpn-benchmark  # optional local benchmark

# Docs: the options reference is generated, not committed.
bash scripts/generate-options-doc.sh x86_64-linux
bun install --cwd site --frozen-lockfile && bun run --cwd site build
```

VM checks run on x86_64 Linux; aarch64 checks evaluate configuration only.
See [CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md).
Licensed under [MIT](LICENSE).
