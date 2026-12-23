# portForwarding: the port that a provider assigns over NAT-PMP reaches the
# firewall and the services, follows changes, and closes with the lease.
{ lib, ... }:
let
  common = import ../common.nix;
  inherit (common) tunnel;
in
{
  name = "vpn-confinement-port-forwarding";

  nodes.provider = { pkgs, ... }: {
    imports = [ ./provider.nix ];
    environment.systemPackages = [ pkgs.netcat-openbsd ];
    # Silent until the test writes the port that it grants.
    systemd.services.natpmp = {
      wantedBy = [ "multi-user.target" ];
      after = [ "wireguard-wg-srv.service" ];
      serviceConfig = {
        ExecStart = "${
          lib.getExe' (pkgs.callPackage ../tools/package.nix { }) "natpmp"
        } ${tunnel.server4} /run/port";
        Restart = "on-failure";
      };
    };
  };

  nodes.client = { nodes, pkgs, ... }: {
    imports = [
      ../../modules
      ../../examples/qbittorrent.nix
    ];
    environment = {
      etc."provider.conf" = {
        mode = "0400";
        text = common.providerFile nodes.provider.networking.primaryIPAddress;
      };
      systemPackages = [ pkgs.nftables ];
    };
    services.vpnConfinement.namespaces.torrents = {
      wireguard.configFile = lib.mkForce "/etc/provider.conf";
      # Under an allow list, only the rule for the gateway lets NAT-PMP out.
      egress = {
        mode = "allowList";
        allowedTcpPorts = [ 8080 ];
      };
      portForwarding = {
        enable = true;
        gateway = tunnel.server4;
      };
    };
    systemd.services = {
      qbittorrent.vpn.forwardedPortVariable = "QBT_TORRENTING_PORT";
      # A command for programs that cannot read the variable themselves.
      told = {
        wantedBy = [ "multi-user.target" ];
        vpn = {
          enable = true;
          forwardedPortVariable = "PORT";
        };
        serviceConfig = {
          DynamicUser = true;
          Type = "oneshot";
          RemainAfterExit = true;
        };
        script = ''echo "port is ''${PORT-unknown}"'';
      };
    };
    specialisation.policy.configuration.services.vpnConfinement.namespaces.torrents.egress.allowedTcpPorts =
      [ 8443 ];
  };

  testScript = ''
    import json

    def doctor():
        return json.loads(client.succeed("vpn-confinement-doctor --json || true"))[0]

    def grant(port):
        provider.succeed(f"echo {port} > /run/port.new && mv /run/port.new /run/port")

    def listening(port):
        """qBittorrent listens on the port, and the provider's side reaches it."""
        client.wait_until_succeeds(f"ip netns exec torrents ss -ltnp | grep ':{port} ' | grep -q qbittorrent", timeout=60)
        client.wait_until_succeeds(f"ip netns exec torrents ss -lunp | grep ':{port} ' | grep -q qbittorrent", timeout=60)
        provider.succeed(f"nc -z -w 3 ${tunnel.a4} {port}")

    def invocation(unit):
        return client.succeed(f"systemctl show -p InvocationID --value {unit}").strip()

    forwarding = "vpn-confinement-port-forwarding@torrents"

    start_all()
    provider.wait_for_unit("natpmp.service")
    client.wait_for_unit("wireguard-wg-torrents.service")

    with subtest("services start without a port when the provider gives none"):
        client.wait_for_unit("qbittorrent.service", timeout=120)
        client.succeed(f"journalctl -u {forwarding} | grep -q 'does not answer'")
        client.succeed("journalctl -u told | grep -q 'port is unknown'")
        report = doctor()
        assert [p["code"] for p in report["problems"]] == ["forwarding"], report

    with subtest("the granted port opens, and services restart with it"):
        grant(53186)
        client.wait_until_succeeds("journalctl -u told | grep -q 'port is 53186'", timeout=60)
        listening(53186)
        client.wait_until_succeeds("vpn-confinement-doctor | grep -q 'port 53186'", timeout=30)
        report = doctor()
        assert not report["problems"] and report["firewall"] == "match", report
        provider.fail("nc -z -w 3 ${tunnel.a4} 53187")

    with subtest("the forwarding unit is unprivileged and the port is its only power"):
        pid = client.succeed(f"systemctl show {forwarding} -p MainPID --value").strip()
        status = client.succeed(f"cat /proc/{pid}/status")
        assert "CapEff:\t0000000000001000" in status, status
        assert "Uid:\t0" not in status, status

    with subtest("a new firewall policy keeps the port, and a restart keeps the services"):
        before = invocation("qbittorrent"), invocation(forwarding)
        client.succeed("/run/current-system/specialisation/policy/bin/switch-to-configuration test")
        assert "8443" in client.succeed("ip netns exec torrents nft list chain inet vpnc output")
        assert (invocation("qbittorrent"), invocation(forwarding)) == before
        provider.succeed("nc -z -w 3 ${tunnel.a4} 53186")
        client.succeed(f"systemctl restart {forwarding}")
        listening(53186)
        assert invocation("qbittorrent") == before[0]

    with subtest("services follow a new port, and the old one closes"):
        grant(40123)
        client.wait_until_succeeds("journalctl -u told | grep -q 'port is 40123'", timeout=60)
        listening(40123)
        # The set has this port and no other.
        report = doctor()
        assert report["forwardedPort"] == 40123, report

    with subtest("services follow a port that changed while the forwarding unit was down"):
        client.succeed(f"systemctl stop {forwarding}.service")
        client.succeed("systemctl is-active qbittorrent told")
        grant(40200)
        client.succeed(f"systemctl start {forwarding}.service")
        client.wait_until_succeeds("journalctl -u told | grep -q 'port is 40200'", timeout=60)
        listening(40200)

    with subtest("a port that the namespace uses for something else stays closed"):
        grant(8080)
        client.wait_until_succeeds(f"journalctl -u {forwarding} | grep -q 'port 8080, which this namespace uses'", timeout=60)
        provider.fail("nc -z -w 3 ${tunnel.a4} 8080")

    with subtest("the port closes when the lease ends"):
        provider.succeed("systemctl stop natpmp")
        client.wait_until_succeeds("(vpn-confinement-doctor --json || true) | grep -q '\"forwardedPort\": null'", timeout=90)
        client.succeed("systemctl is-active qbittorrent")

    with subtest("services without a port follow a restart that brings one"):
        client.succeed(f"systemctl restart {forwarding}")
        client.succeed("grep 'no port' /run/vpn-confinement-port/torrents/*")
        provider.succeed("systemctl start natpmp")
        grant(40300)
        client.succeed(f"systemctl restart {forwarding}")
        client.wait_until_succeeds("journalctl -u told | grep -q 'port is 40300'", timeout=60)
        listening(40300)

    with subtest("a tunnel restart brings the port back"):
        grant(53186)
        restarts = invocation("vpn-confinement-port-changed@torrents")
        client.succeed("systemctl restart wireguard-wg-torrents.service")
        client.wait_for_unit("qbittorrent.service", timeout=60)
        listening(53186)
        # They started with the port. A second start right away can make them hang.
        assert invocation("vpn-confinement-port-changed@torrents") == restarts
  '';
}
