<div align="center">
  <img src="logo.png" alt="" width="160" />

  <h1>VPN Confinement</h1>

  <p><strong>Your service uses the VPN, or nothing at all.</strong></p>
  <p>A NixOS module that sends the services you choose through WireGuard.<br />
  If the tunnel drops, their traffic stops instead of leaking.</p>

  <p>
    <a href="https://nix-forge.github.io/vpn-confinement/docs/quick-start/"><strong>Quick start</strong></a> ·
    <a href="https://nix-forge.github.io/vpn-confinement/docs/">Documentation</a> ·
    <a href="https://nix-forge.github.io/vpn-confinement/docs/recipes/qbittorrent/">Recipes</a> ·
    <a href="https://nix-forge.github.io/vpn-confinement/docs/reference/options/">Options</a>
  </p>

  <a href="https://nixos.org"><img src="https://img.shields.io/badge/NixOS-26.11%20%7C%20unstable-5277C3?logo=nixos&logoColor=white" alt="NixOS 26.11 and unstable" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/nix-forge/vpn-confinement" alt="MIT license" /></a>
  <a href="https://scorecard.dev/viewer/?uri=github.com/nix-forge/vpn-confinement"><img src="https://api.scorecard.dev/projects/github.com/nix-forge/vpn-confinement/badge" alt="OpenSSF Scorecard" /></a>
  <a href="https://www.bestpractices.dev/en/projects/14640/passing"><img src="https://www.bestpractices.dev/projects/14640/badge" alt="OpenSSF Best Practices" /></a>
  <a href="https://www.bestpractices.dev/en/projects/14640/baseline-2"><img src="https://www.bestpractices.dev/projects/14640/baseline" alt="OpenSSF Baseline" /></a>
</div>

<br />

<picture>
  <source media="(prefers-color-scheme: dark)" srcset=".github/assets/confinement-dark.svg" />
  <img src=".github/assets/confinement-light.svg" alt="With the tunnel up, qBittorrent reaches the Internet through the VPN server. With the tunnel down, its traffic stops. Jellyfin uses the normal connection in both cases." width="100%" />
</picture>

## Why use it

- **No fallback.** The service lives in its own network namespace, and the
  WireGuard interface is the only way out.
- **Two settings to start.** Point it at your provider's WireGuard file and set
  `vpn.enable = true` on a service. Everything else on the host keeps its normal
  network.
- **The common leaks are closed.** DNS goes to your provider's resolver through
  the tunnel, IPv6 is off, and host daemons cannot make connections for the
  service.
- **Made for real setups.** Web UIs on `localhost` or the LAN, forwarded ports
  that the provider changes, Podman containers and desktop apps are built in.
- **Mistakes fail the build.** Root services, exposed keys and unsafe endpoints
  are rejected before you switch.
- **Problems come with a fix.** `vpn-confinement-doctor` finds the cause and
  prints the command to run.
- **Tested from the outside.** On every pull request, a second virtual machine
  [records everything the host sends](tests/vm/leaks.nix) while the tunnel is
  cut, restarted and reconfigured.

## Quick start

You need NixOS 26.11 or unstable with flakes, and a WireGuard configuration file
from your VPN provider.

**1. Add the module to your flake.**

```nix
{
  inputs.vpn-confinement = {
    url = "github:nix-forge/vpn-confinement";
    inputs.nixpkgs.follows = "nixpkgs";
  };

  # In the modules list of your nixosSystem:
  #   vpn-confinement.nixosModules.default
}
```

**2. Save the provider's file** where only root can read it. Paste its contents
into the editor.

```bash
sudo install -d -m 0700 /var/lib/vpn-confinement
sudo install -m 0600 /dev/null /var/lib/vpn-confinement/vpn.conf
sudoedit /var/lib/vpn-confinement/vpn.conf
```

**3. Declare the tunnel and pick a service.**

```nix
{
  services.vpnConfinement.namespaces.vpn = {
    wireguard.configFile = "/var/lib/vpn-confinement/vpn.conf";
    publishToLocalhost.tcp = [ 8080 ]; # optional: a web UI at http://localhost:8080
  };

  systemd.services.my-service.vpn.enable = true;
}
```

**4. Rebuild and check.**

```console
$ sudo vpn-confinement-doctor
vpn: OK
  wg0; balanced profile; DNS strict; IPv6 disable
  published to localhost: host port 8080, namespace port 8080
  service my-service: active, in namespace
  handshakes: 6 s ago
```

The [full quick start](https://nix-forge.github.io/vpn-confinement/docs/quick-start/)
also shows how to compare the service's public address with your own, and how to
declare the tunnel in Nix instead, so that mistakes in it fail the build.

## Recipes and guides

| I want to | Read |
| --- | --- |
| Run a torrent client | [qBittorrent](https://nix-forge.github.io/vpn-confinement/docs/recipes/qbittorrent/) or [Transmission](https://nix-forge.github.io/vpn-confinement/docs/recipes/transmission/) |
| Open a service's web UI, from the host or the LAN | [Open a web UI](https://nix-forge.github.io/vpn-confinement/docs/guides/web-ui/) |
| Connect Prowlarr to Sonarr, or an app to a database | [Reach host and LAN services](https://nix-forge.github.io/vpn-confinement/docs/guides/host-services/) |
| Run a command or a browser through the VPN | [Run a command](https://nix-forge.github.io/vpn-confinement/docs/guides/run-a-command/) |
| Confine a Podman container | [Confine a container](https://nix-forge.github.io/vpn-confinement/docs/guides/containers/) |
| Use a forwarded port, also a changing one from Proton VPN | [Accept incoming connections](https://nix-forge.github.io/vpn-confinement/docs/guides/incoming-ports/) |
| Use sops-nix or agenix | [Manage keys](https://nix-forge.github.io/vpn-confinement/docs/guides/secrets/) |
| Fix a problem | [Troubleshooting](https://nix-forge.github.io/vpn-confinement/docs/help/troubleshooting/) |

The recipes in [`examples/`](examples) are covered by the VM tests.

## Is it the right tool?

It confines **systemd services**, **Podman containers** and **single programs** on
**NixOS** with **WireGuard**. For Docker, OpenVPN or a whole machine, the
[comparison](https://nix-forge.github.io/vpn-confinement/docs/concepts/comparison/)
points to better options.

It prevents traffic from bypassing the VPN. It does not make you anonymous: your
VPN provider still sees your traffic, and your ISP still sees that you use a VPN.
Read the
[threat model](https://nix-forge.github.io/vpn-confinement/docs/concepts/threat-model/)
for the exact guarantees and limits.

## Contributing

Bug reports, recipes for other services and documentation fixes are welcome. See
[CONTRIBUTING.md](CONTRIBUTING.md) to get started, [SUPPORT.md](SUPPORT.md) for
help, and [SECURITY.md](SECURITY.md) to report a vulnerability privately.

If this module is useful to you, a star helps other NixOS users find it.

Licensed under [MIT](LICENSE).
