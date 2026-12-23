---
title: Confine a container
description: Run a Podman container from your NixOS configuration through the VPN.
---

Containers from `virtualisation.oci-containers` can use a namespace too. Set
`vpn.enable` on the container:

```nix
services.vpnConfinement.namespaces.vpn = {
  wireguard.configFile = "/var/lib/vpn-confinement/vpn.conf";
  publishToLocalhost.tcp = [ 8080 ]; # the port inside the container
};

virtualisation.oci-containers = {
  backend = "podman";
  containers.my-app = {
    image = "docker.io/example/my-app:1.0";
    volumes = [ "/var/lib/my-app:/data" ];
    vpn.enable = true;
  };
};
```

The container joins the namespace: the tunnel is its only way out, and it uses
the namespace's DNS servers. It starts after the tunnel and stops with it.
`sudo vpn-confinement-doctor` checks it like a service.

- **Remove `ports`.** Publish ports with `publishToLocalhost` or `publishToLan`,
  as for a [web UI](./web-ui.md). There is no port mapping in the container.
- **Ports are shared.** Two containers or services in one namespace cannot listen
  on the same port. They reach each other at `127.0.0.1`.
- **Podman only.** Docker cannot join a namespace by its path, and rootless
  Podman cannot join one that belongs to root.
- **`/etc/hosts` has only `localhost`**, because Podman would write the host's
  address there. Entries of `networking.hosts` are not visible in the container.
- **No variable for a forwarded port.** `vpn.forwardedPortVariable` is for
  services. If the program has an API, set its port from a
  [small service](./incoming-ports.md#programs-without-such-a-variable).
- **Images are downloaded outside the tunnel**, by Podman on the host.

## What is checked

A service gets the module's sandbox. A container has its own from Podman, and
evaluation rejects the common ways to open it: `privileged`, capabilities such as
`NET_ADMIN`, other networks, and mounts of `/run`, the Docker or Podman socket or
the Nix daemon. It does not judge every setting. For example, a disk in `devices`
or a writable mount of `/etc` still gives the container control of the host. What
runs in the image cannot be checked, and processes in it may be root. For that
reason, `highAssurance` and `servicePolicy = "enforced"` namespaces reject
containers.

If NixOS has a module for the program, prefer the
[service](./confine-a-service.md): its sandbox is stricter.
