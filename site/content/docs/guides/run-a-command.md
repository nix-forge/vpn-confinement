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

- **It ends with you.** If you press Ctrl-C or close the terminal, the command
  stops too.

## Run a desktop app

`--desktop` runs a graphical program as you, for example a browser:

```bash
sudo vpn-confinement-run --desktop vpn firefox
```

It gets your Wayland display, sound and graphics card. It does not get your home
directory, your other programs and terminals, or your session's D-Bus, through
which it could start programs outside the VPN. This has some effects:

- **It has a home directory of its own**,
  `/var/lib/vpn-confinement-desktop/<namespace>/<you>`, which stays between runs.
  Browser profiles and downloads are there. Your normal browser profile is not
  used, and both can run at the same time.
- **Wayland only.** X11 programs can control each other, so a confined one could
  type into a terminal outside.
- **No portals.** File dialogs show only the program's own home, and
  notifications and screen sharing do not work.
- **Files outside your home stay readable.** If you keep a copy of it elsewhere,
  for example under `/persist`, a program can read what you can read there.
- **For programs you trust.** The display and sound servers are outside the
  namespace. A normal program does not use them to reach the network, but a
  hostile one might try. Some compositors also let every program type into other
  windows. `highAssurance` namespaces reject `--desktop`.

To start it without a password, for example from a desktop entry, allow this one
command:

```nix
security.sudo.extraRules = [
  {
    users = [ "alice" ];
    commands = [
      {
        command = "/run/current-system/sw/bin/vpn-confinement-run --desktop vpn *";
        options = [ "NOPASSWD" ];
      }
    ];
  }
];
```

## Why not ip netns exec

`ip netns exec` is no replacement: it changes only the network. The command
would still run as root, and could ask host daemons to connect for it.
