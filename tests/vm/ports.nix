# Ports of a confined service: publishToLocalhost and publishToLan from the host
# and its network, connectToLan to that network, and port changes that keep the
# tunnel and open connections.
{ lib, ... }:
let
  common = import ../common.nix;
  inherit (common) tunnel;
  # Not a private address.
  public = host: "203.0.113.${toString host}";
in
{
  name = "vpn-confinement-ports";

  # The VPN server, and a machine on the client's local network.
  nodes.provider = { pkgs, ... }: {
    imports = [ ./provider.nix ];
    environment.systemPackages = [
      pkgs.curl
      pkgs.socat
    ];
    # This machine is on the local network and at the end of the tunnel, so it
    # answers with the address that a client came from.
    systemd.services.whence = {
      wantedBy = [ "multi-user.target" ];
      serviceConfig.ExecStart = "${lib.getExe pkgs.socat} TCP-LISTEN:8090,fork,reuseaddr EXEC:${pkgs.writeShellScript "whence" ''
        while read -r line && [ "$line" != $'\r' ]; do :; done
        printf 'HTTP/1.0 200 OK\r\n\r\n%s\n' "$SOCAT_PEERADDR"
      ''}";
    };
    # Looks for announcements, as a machine on the local network does.
    services.avahi.enable = true;
  };

  nodes.client =
    { nodes, pkgs, ... }:
    let
      httpd = "${lib.getExe pkgs.darkhttpd} ${pkgs.writeTextDir "index.html" "confined"}";
    in
    {
      imports = [ ../../modules ];
      environment.etc."provider.conf" = {
        mode = "0400";
        text = common.providerFile nodes.provider.networking.primaryIPAddress;
      };
      environment.systemPackages = [
        pkgs.curl
        pkgs.nftables
        pkgs.wireguard-tools
      ];

      services.vpnConfinement.namespaces.vpn = {
        wireguard.configFile = "/etc/provider.conf";
        publishToLocalhost.tcp = [ 8080 ];
        publishToLan.tcp = [
          {
            port = 8080;
            hostPort = 9090;
            mdns.name = "Web & more on %h";
          }
        ];
        connectToLan.tcp = [
          {
            address = nodes.provider.networking.primaryIPAddress;
            port = 8090;
            localPort = 8181;
          }
        ];
        ingress.fromTunnel.tcp = [
          7000
          7002
        ];
      };

      services.avahi = {
        enable = true;
        settings.publish = {
          disable-publishing = false;
          publish-addresses = true;
        };
      };

      systemd.services = {
        # Listens on the namespace's loopback only, as many web UIs do.
        web = {
          wantedBy = [ "multi-user.target" ];
          vpn = {
            enable = true;
            restrictBind = true;
          };
          serviceConfig = {
            DynamicUser = true;
            ExecStart = "${httpd} --port 8080 --addr 127.0.0.1";
          };
        };
        # Answers long connections from the tunnel side.
        echo = {
          wantedBy = [ "multi-user.target" ];
          vpn.enable = true;
          serviceConfig = {
            DynamicUser = true;
            ExecStart = "${lib.getExe pkgs.socat} TCP-LISTEN:7000,fork,reuseaddr SYSTEM:cat";
          };
        };
        # Talks to its clients and never hears from them.
        ticker = {
          wantedBy = [ "multi-user.target" ];
          vpn.enable = true;
          serviceConfig = {
            DynamicUser = true;
            ExecStart = "${lib.getExe pkgs.socat} TCP-LISTEN:7002,fork,reuseaddr SYSTEM:'while echo tick; do sleep 1; done'";
          };
        };
      };

      # Port changes: one more for the tunnel side, then the first ones gone.
      specialisation = {
        more.configuration.services.vpnConfinement.namespaces.vpn.ingress.fromTunnel.tcp = [ 7001 ];
        fewer.configuration.services.vpnConfinement.namespaces.vpn = {
          ingress.fromTunnel.tcp = lib.mkForce [ 7001 ];
          publishToLocalhost.tcp = lib.mkForce [
            8080
            {
              port = 8080;
              hostPort = 8088;
            }
          ];
        };
      };
    };

  testScript =
    { nodes, ... }:
    let
      client = nodes.client.networking.primaryIPAddress;
      lan = nodes.provider.networking.primaryIPAddress;
    in
    ''
      def running():
          """The two services and the units they depend on. Not web: restrictBind lists the ports in its own unit."""
          return client.succeed("systemctl show -p InvocationID --value echo ticker wireguard-wg0 vpn-confinement-netns@vpn")

      def ticks():
          return int(provider.succeed("wc -l < /tmp/ticks"))

      start_all()
      provider.wait_for_unit("canary.service")
      client.wait_for_unit("web.service")
      client.wait_for_unit("echo.service")
      # Healthy without a resolver: the file has only addresses.
      client.wait_until_succeeds("vpn-confinement-doctor", timeout=60)

      with subtest("published ports reach a service that listens on its own loopback"):
          client.succeed("curl -sf --max-time 3 http://localhost:8080 | grep -qx confined")
          client.succeed("curl -sf --max-time 3 http://127.0.0.1:8080 | grep -qx confined")
          provider.succeed("curl -sf --max-time 3 http://${client}:9090 | grep -qx confined")

      with subtest("each port is open only to those it is published to"):
          provider.fail("curl -s --max-time 3 http://${client}:8080")
          provider.succeed("ip addr add ${public 9}/24 dev eth1")
          client.succeed("ip addr add ${public 1}/24 dev eth1")
          provider.succeed("ping -c 1 -W 3 ${public 1}")
          provider.fail("curl -s --max-time 3 --interface ${public 9} http://${public 1}:9090")
          # Nothing is routed, and the service cannot use the way back.
          assert client.succeed("sysctl -n net.ipv4.ip_forward").strip() == "0"
          run = "vpn-confinement-run vpn curl -s --max-time 5"
          client.succeed(f"{run} http://${tunnel.server4}:8080 | grep -q canary")
          client.fail(f"{run} http://${client}:9090")

      with subtest("connectToLan reaches one port of another machine, and only that"):
          assert client.succeed(f"{run} http://127.0.0.1:8181").strip() == "${client}"
          assert client.succeed(f"{run} http://${lan}:8090").strip() == "${tunnel.a4}"

      with subtest("the host announces a published port over mDNS"):
          found = provider.wait_until_succeeds(
              "avahi-browse --resolve --terminate --parsable _http._tcp | grep '^=;eth1;IPv4;'", timeout=60
          )
          assert "Web\\032\\038\\032more\\032on\\032client;" in found and ";client.local;" in found and ";9090;" in found, found

      with subtest("a policy change keeps the tunnel, the services and allowed connections"):
          before = running()
          # One connection to the echo service, fed through a pipe.
          provider.succeed(
              "mkfifo /tmp/say; systemd-run --unit talk $(type -P sh) -c"
              " \"exec 3<>/tmp/say; exec $(type -P socat) -T 600 STDIO TCP:${tunnel.a4}:7000 <&3 >/tmp/heard\""
          )
          provider.succeed("echo one > /tmp/say")
          provider.wait_until_succeeds("grep -qx one /tmp/heard", timeout=10)
          provider.succeed("systemd-run --unit listen $(type -P sh) -c \"exec $(type -P socat) -u TCP:${tunnel.a4}:7002 - >/tmp/ticks\"")
          provider.wait_until_succeeds("grep -q tick /tmp/ticks", timeout=10)

          base = client.succeed("readlink -f /run/current-system").strip()
          switched = client.succeed(f"{base}/specialisation/more/bin/switch-to-configuration test 2>&1")
          assert running() == before, f"services restarted: {switched}"
          assert "7001" in client.succeed("ip netns exec vpn nft list chain inet vpnc input")
          provider.succeed("echo two > /tmp/say")
          try:
              provider.wait_until_succeeds("grep -qx two /tmp/heard", timeout=60)
          except Exception:
              # Which side lost it: the sender, the tunnel or the new policy.
              print(provider.execute("cat /tmp/heard; ss -tnoi; wg show; systemctl status --no-pager talk")[1])
              print(client.execute(
                  "ip netns exec vpn sh -c 'ss -tnoi; wg show; nft list ruleset'; nft list ruleset"
              )[1])
              raise
          heard = ticks()
          provider.wait_until_succeeds(f"test $(wc -l < /tmp/ticks) -gt {heard + 1}", timeout=60)
          client.wait_until_succeeds("vpn-confinement-doctor", timeout=30)

      with subtest("a port that is taken away loses its open connections, whoever talks first"):
          client.succeed(f"{base}/specialisation/fewer/bin/switch-to-configuration test")
          assert running() == before, "services restarted"
          # What was on its way may still arrive.
          provider.succeed("sleep 2")
          heard = ticks()
          provider.succeed("echo three > /tmp/say; sleep 5")
          provider.fail("grep -qx three /tmp/heard")
          assert ticks() == heard, "the service still reaches the client"

      with subtest("a new host port works at once"):
          client.wait_until_succeeds("curl -sf --max-time 3 http://localhost:8080 | grep -qx confined", timeout=20)
          client.succeed("curl -sf --max-time 3 http://localhost:8088 | grep -qx confined")
    '';
}
