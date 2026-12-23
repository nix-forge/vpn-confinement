# vpn-confinement-run --desktop: a Wayland program of a logged-in user, with that
# user's display and nothing else of the session. The compositor is headless.
{ lib, ... }:
let
  common = import ../common.nix;
  inherit (common) tunnel;
in
{
  name = "vpn-confinement-desktop";

  nodes.machine = { pkgs, ... }: {
    imports = [
      ../../modules
      ./loopback-peer.nix
    ];
    users.users.alice = {
      isNormalUser = true;
      uid = 1000;
      linger = true;
      packages = [ pkgs.wayland-utils ];
    };
    environment.systemPackages = [
      pkgs.curl
      pkgs.jq
      pkgs.socat
    ];
    # What the guide shows, so that a desktop entry needs no password.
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
    systemd.user.services.compositor = {
      wantedBy = [ "default.target" ];
      serviceConfig.ExecStart = "${lib.getExe pkgs.weston} --backend=headless --socket=wayland-1 --idle-time=0";
    };
    services.vpnConfinement.namespaces = {
      vpn = {
        wireguard.interface = "wg-vpn";
        dns.servers = [ tunnel.server4 ];
      };
      assured = {
        wireguard.interface = "wg-assured";
        dns.servers = [ tunnel.server4 ];
        securityProfile = "highAssurance";
        egress.allowedCidrs = [ "10.100.0.0/24" ];
      };
    };
    networking.wireguard.interfaces =
      lib.mapAttrs
        (_: key: {
          ips = [ "${tunnel."${key}4"}/32" ];
          privateKeyFile = "/etc/wg-test/${key}.key";
          peers = [
            {
              publicKey = common.keys.server.public;
              endpoint = "127.0.0.1:${toString common.wireguardPort}";
              allowedIPs = [ "0.0.0.0/0" ];
            }
          ];
        })
        {
          wg-vpn = "a";
          wg-assured = "b";
        };
  };

  testScript = ''
    import shlex

    machine.wait_for_unit("multi-user.target")
    machine.wait_for_unit("wireguard-wg-vpn.service")
    machine.wait_until_succeeds("test -S /run/user/1000/wayland-1", timeout=60)

    def alice(command):
        """Runs a command as alice does, from a login shell."""
        return f"su - alice -c {shlex.quote(command)}"

    run = "sudo -n vpn-confinement-run --desktop vpn"

    with subtest("a program reaches the display and the tunnel, as its user"):
        # wayland-info is installed for alice only.
        assert "wl_compositor" in machine.succeed(alice(f"{run} wayland-info"))
        assert machine.succeed(alice(f"{run} id -un")).strip() == "alice"
        machine.wait_until_succeeds(alice(f"{run} curl -sf --max-time 3 http://${tunnel.server4}:8080 | grep -q canary"), timeout=60)

    with subtest("the rest of the session stays out of reach"):
        machine.succeed("touch /home/alice/secret && test -S /run/user/1000/bus && test -S /run/user/1000/systemd/private")
        for path in ["/home/alice/secret", "/run/user/1000/bus", "/run/user/1000/systemd/private", "/run/dbus/system_bus_socket", "/run/nscd/socket"]:
            machine.fail(alice(f"{run} test -e {path}"))
        machine.fail(alice(f"{run} systemd-run --user true"))
        machine.succeed("pgrep -u alice weston")
        machine.fail(alice(f"{run} pgrep weston"))
        status = machine.succeed(alice(f"{run} cat /proc/self/status"))
        assert "NoNewPrivs:\t1" in status and "CapEff:\t0000000000000000" in status, status
        links = machine.succeed(alice(f"{run} ls /sys/class/net")).split()
        assert "eth0" not in links and "eth1" not in links, links

        # Also not a terminal of the same user, from a program in a terminal.
        machine.succeed(alice(f"script -qec '{run} test -t 1' /dev/null"))
        machine.fail(alice(f"script -qec '{run} ls /dev/pts' /dev/null"))

    with subtest("a link in the session directory leads nowhere"):
        # Root would follow it into a directory that alice cannot enter.
        machine.succeed("install -d -m 700 /root/private && echo secret > /root/private/file && systemd-run --unit other socat UNIX-LISTEN:/root/private/socket,fork,mode=666 /dev/null")
        machine.wait_until_succeeds("test -S /root/private/socket")
        sound = "/run/vpn-confinement-desktop/pipewire"
        for target in ["/root/private", "/root/private/file", "/root/private/socket"]:
            machine.succeed(alice(f"ln -sfn {target} /run/user/1000/pipewire-0"))
            machine.fail(alice(f"{run} test -e {sound}"))
        machine.succeed(alice("ln -sfn wayland-1 /run/user/1000/pipewire-0"))
        machine.succeed(alice(f"{run} test -S {sound}"))
        machine.succeed(alice("rm /run/user/1000/pipewire-0"))
        # Nothing stays behind.
        machine.fail("ls -d /run/vpn-confinement-desktop-* || grep vpn-confinement-desktop /proc/mounts")

    with subtest("it has a home of its own, which stays"):
        machine.succeed(alice(f"{run} sh -c 'echo kept > $HOME/file; test -w $XDG_RUNTIME_DIR'"))
        assert machine.succeed(alice(f"{run} sh -c 'cat $HOME/file'")).strip() == "kept"
        # The user finds downloads there.
        machine.succeed(alice("cat /var/lib/vpn-confinement-desktop/vpn/alice/file"))
        machine.succeed("test $(stat -c %a:%U /var/lib/vpn-confinement-desktop/vpn/alice) = 700:alice")

    with subtest("browsers can sandbox their processes, without a way out"):
        machine.succeed(alice(f"{run} unshare --user --map-root-user --net --mount true"))
        machine.fail(alice(f"{run} unshare --user --map-root-user --mount umount /run"))
        machine.fail(alice(f"{run} unshare --user --map-root-user --mount umount /home"))

    with subtest("it refuses what it cannot confine"):
        status, output = machine.execute("vpn-confinement-run --desktop vpn true 2>&1")
        assert status == 1 and "call it with sudo from your own session" in output, output
        status, output = machine.execute("SUDO_UID=1000 vpn-confinement-run --desktop assured true 2>&1")
        assert status == 2 and "highAssurance" in output, output
        machine.succeed("systemctl --user -M alice@ stop compositor && rm -f /run/user/1000/wayland-*")
        status, output = machine.execute("SUDO_UID=1000 vpn-confinement-run --desktop vpn true 2>&1")
        assert status == 1 and "no Wayland session of alice" in output, output
  '';
}
