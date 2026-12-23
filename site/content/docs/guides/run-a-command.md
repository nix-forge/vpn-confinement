---
title: Run a command
description: Run a single command through the VPN, with the same confinement as a service.
---

`vpn-confinement-run` starts one command in a namespace:

```bash
sudo vpn-confinement-run vpn curl https://api.ipify.org
```

The first argument is the namespace. The command gets the namespace's network
and DNS, and the same sandbox as a confined service. Use it to check your public
address, or to test what a service can reach.

- **It runs as a temporary user**, not as you or root. It cannot read your home
  directory or change files on the host. Send files through standard input and
  output:

  ```bash
  sudo vpn-confinement-run vpn curl -sS https://example.org/file > file
  ```

- **It follows the tunnel.** A stopped tunnel is started first. If the tunnel
  stops or restarts, the command ends.

- **It is not for desktop apps**, which need your display, sound and files. The
  [comparison](../concepts/comparison.md) names a project that runs them.

`ip netns exec` is no replacement: it changes only the network. The command
would still run as root, and could ask host daemons to connect for it.
