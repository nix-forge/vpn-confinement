---
title: Accept incoming connections
description: Open a port that your VPN provider forwards to you, fixed or assigned.
---

Some providers forward a port on their server to your tunnel, which lets
torrent peers connect to you. How to set it up depends on who chooses the port:

| Your provider | Use |
| --- | --- |
| gives you a fixed port, for example in your account settings | [`ingress.fromTunnel`](#a-fixed-port) |
| assigns a port over NAT-PMP, as Proton VPN does | [`portForwarding`](#a-port-that-the-provider-assigns) |

Everything else arriving through the tunnel stays blocked.

## A fixed port

Open the port on the tunnel side of the namespace, and set the same port in the
application:

```nix
services.vpnConfinement.namespaces.vpn.ingress.fromTunnel = {
  tcp = [ 51413 ];
  udp = [ 51413 ];
};
```

Request the port from your provider first. The module opens its own firewall,
but cannot create the mapping on the provider's side.

## A port that the provider assigns

With NAT-PMP, the provider chooses the port, and you must renew it every
minute. The module does both, and gives the port to your service in an environment
variable:

```nix
services.vpnConfinement.namespaces.vpn.portForwarding.enable = true;

systemd.services.qbittorrent.vpn = {
  enable = true;
  forwardedPortVariable = "QBT_TORRENTING_PORT"; # qBittorrent reads its port here
};
```

For Proton VPN, you need a paid plan. Create the WireGuard file with **NAT-PMP
(Port Forwarding)** on and choose a P2P server. Another provider can have another
gateway address: set it in `portForwarding.gateway`.

`sudo vpn-confinement-doctor` shows the port:

```text
vpn: OK
  wg0; balanced profile; DNS strict; IPv6 disable
  forwarded by the provider: port 53186
```

- **The service restarts when the port changes.** The port normally stays the
  same while the tunnel is up.
- **Without a port, the service still starts** after 20 seconds, without the
  variable. Peers then cannot connect to it. It restarts once there is a port.
- **The port closes by itself** within two minutes when the provider stops
  forwarding it.
- **Ports with another use stay closed.** If the provider assigns the port of
  your web UI, the module does not open it. It knows only the ports in your
  namespace options. Let a program that listens on another port use `127.0.0.1`.
- **`vpn.restrictBind` does not work with it**, because the port is not known when
  you build.

### Programs without such a variable

Use the variable in the command, and give it a value for the time without a
port:

```nix
systemd.services.my-service = {
  vpn = {
    enable = true;
    forwardedPortVariable = "PEER_PORT";
  };
  environment.PEER_PORT = "51413";
  serviceConfig.ExecStart = "${lib.getExe pkgs.my-program} --port \${PEER_PORT}";
};
```

A program that changes its port through an API needs a small service of its own:

```nix
systemd.services.set-port = {
  wantedBy = [ "my-service.service" ];
  partOf = [ "my-service.service" ];
  after = [ "my-service.service" ];
  vpn = {
    enable = true;
    forwardedPortVariable = "PEER_PORT";
  };
  serviceConfig = {
    DynamicUser = true;
    Type = "oneshot";
    RemainAfterExit = true; # so that a new port runs it again
  };
  # It must not fail, or it would not run again for a new port.
  script = ''
    if [ -n "''${PEER_PORT-}" ]; then
      ${lib.getExe pkgs.curl} --fail --retry 10 --retry-connrefused \
        --data "port=$PEER_PORT" http://127.0.0.1:8080/api/port || true
    fi
  '';
};
```

## In both cases

- **Turn off UPnP and NAT-PMP** in the application. They are meant for home
  routers.
- **Do not open the port in `networking.firewall`.** That is the host's
  firewall, and this traffic never passes through it.

To reach a [web UI](./web-ui.md) from the host or your LAN, use the
`publishTo…` options instead.
