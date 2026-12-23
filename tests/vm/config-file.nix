# wireguard.configFile, from boot without a working name server to a mistake in
# the file: endpoints that are host names, what is applied, and who can read it.
{ lib, ... }:
let
  common = import ../common.nix;
  inherit (common) tunnel;
  port = toString common.wireguardPort;
  # The VPN server's name moves from a dead address to a live one.
  dead = "192.168.1.77";
in
{
  name = "vpn-confinement-config-file";

  nodes.provider = { pkgs, ... }: {
    imports = [ ./provider.nix ];
    # The uplink's name server, which the test starts late.
    systemd.services.uplink-dns.serviceConfig.ExecStart = lib.concatStringsSep " " [
      "${lib.getExe pkgs.dnsmasq} --keep-in-foreground --pid-file= --no-resolv --no-hosts"
      "--interface=eth1 --bind-dynamic --except-interface=wg-srv --addn-hosts=/run/uplink-hosts"
    ];
  };

  nodes.client = { nodes, pkgs, ... }: {
    imports = [ ../../modules ];
    networking.nameservers = lib.mkForce [ nodes.provider.networking.primaryIPAddress ];
    environment = {
      # A mode makes it a plain file, which the test can change.
      etc."provider.conf" = {
        mode = "0400";
        text = common.providerFile "vpn.provider.example";
      };
      systemPackages = [
        pkgs.curl
        pkgs.nftables
        pkgs.wireguard-tools
      ];
    };
    services.vpnConfinement.namespaces.vpn.wireguard.configFile = "/etc/provider.conf";
    systemd.services.app = {
      wantedBy = [ "multi-user.target" ];
      vpn.enable = true;
      serviceConfig = {
        DynamicUser = true;
        ExecStart = "${lib.getExe' pkgs.coreutils "sleep"} infinity";
      };
    };
  };

  testScript =
    { nodes, ... }:
    let
      provider = nodes.provider.networking.primaryIPAddress;
      canary = "vpn-confinement-run vpn curl -sf --max-time 3 http://${tunnel.server4}:8080 | grep -q canary";
    in
    ''
      import json

      def doctor():
          return json.loads(client.succeed("vpn-confinement-doctor --json || true"))[0]

      provider.start()
      provider.wait_for_unit("canary.service")
      client.start()

      with subtest("services start before the endpoint's name resolves, without a connection"):
          client.wait_for_unit("app.service")
          client.wait_for_unit("multi-user.target")
          client.wait_until_succeeds("journalctl -u vpn-confinement-endpoint-resolver@vpn | grep -q 'cannot resolve vpn.provider.example'")
          report = doctor()
          assert [p["code"] for p in report["problems"]] == ["endpoint"], report
          client.fail("${canary}")

      with subtest("the endpoint is pinned to what its name resolves to, and moves on from a dead address"):
          provider.succeed("printf '%s vpn.provider.example\\n' ${dead} > /run/uplink-hosts; systemctl start uplink-dns")
          client.wait_until_succeeds("ip netns exec vpn wg show wg0 endpoints | grep -q ${dead}:${port}", timeout=60)
          client.succeed("nft list table inet vpn-confinement-endpoint-pinning-vpn | grep -q '${dead} . ${port}'")
          provider.succeed("printf '%s vpn.provider.example\\n' ${provider} > /run/uplink-hosts; systemctl restart uplink-dns")
          client.wait_until_succeeds("ip netns exec vpn wg show wg0 endpoints | grep -q ${provider}:${port}", timeout=90)
          client.fail("nft list ruleset | grep -q ${dead}")
          client.wait_until_succeeds("${canary}", timeout=30)
          client.wait_until_succeeds("vpn-confinement-doctor", timeout=30)

      with subtest("the rest of the provider's file is applied, except its commands"):
          client.succeed("ip -n vpn link show wg0 | grep -q 'mtu 1380'")
          client.fail("ip -n vpn -6 addr show dev wg0 | grep -q ${tunnel.a6}")
          client.fail("test -e /run/post-up-ran")
          pid = client.succeed("systemctl show app -p MainPID --value").strip()
          resolv = client.succeed(f"cat /proc/{pid}/root/etc/resolv.conf")
          assert "nameserver ${tunnel.server4}\nsearch corp.test\n" in resolv, resolv
          # The keys are readable by root only.
          client.succeed("test $(stat -c %a /run/vpn-confinement/vpn/wireguard.conf) = 600")
          client.succeed("su nobody -s /bin/sh -c 'cat /run/vpn-confinement/vpn/resolv.conf'")
          client.fail("su nobody -s /bin/sh -c 'cat /run/vpn-confinement/vpn/wireguard.conf'")

      with subtest("a broken provider file stops everything and is named by the doctor"):
          client.succeed("echo 'Colour = red' >> /etc/provider.conf")
          client.fail("systemctl restart wireguard-wg0.service")
          client.wait_until_succeeds("journalctl -u vpn-confinement-config-file@vpn | grep -q 'wireguard.configFile: line 13: Colour is not a known .Peer. setting'")
          client.fail("systemctl is-active app.service")
          report = doctor()
          assert "vpn-confinement-config-file@vpn is failed" in report["problems"][0]["message"], report
          client.succeed("sed -i /Colour/d /etc/provider.conf; systemctl start wireguard-wg0.service app.service")
          client.wait_until_succeeds("${canary}", timeout=60)
    '';
}
