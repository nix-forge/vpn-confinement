# What users set up: a provider file with a host name, published ports,
# single commands, and rebuilds that keep connections. The client is a router
# for its LAN with a firewall, and has no working name server at boot.
{ lib, ... }:
let
  common = import ./common.nix;
  inherit (common) keys tunnel;
  port = toString common.wireguardPort;
  # The VPN server's name moves from a dead address to a live one.
  dead = "192.168.1.77";
in
{
  name = "vpn-confinement-features";

  defaults = { pkgs, ... }: {
    _module.args.tools = pkgs.callPackage ../tools/package.nix { };
    environment.systemPackages = [
      pkgs.curl
      pkgs.nftables
      pkgs.wireguard-tools
      pkgs.socat
    ];
  };

  # The VPN server, the uplink's name server and a machine on the client's LAN.
  nodes.server = { pkgs, tools, ... }: {
    networking.firewall.enable = false;
    environment.etc."server.key" = {
      text = keys.server.private;
      mode = "0400";
    };
    networking.wireguard.interfaces.wg-srv = {
      ips = [ "${tunnel.server4}/24" ];
      listenPort = common.wireguardPort;
      privateKeyFile = "/etc/server.key";
      peers = [
        {
          publicKey = keys.a.public;
          allowedIPs = [ "${tunnel.a4}/32" ];
        }
      ];
    };
    systemd.services = {
      # Started by the test: the client boots without name resolution.
      uplink-dns.serviceConfig.ExecStart = lib.concatStringsSep " " [
        "${lib.getExe pkgs.dnsmasq} --keep-in-foreground --pid-file= --no-resolv --no-hosts"
        "--interface=eth1 --bind-dynamic --except-interface=wg-srv --addn-hosts=/run/uplink-hosts"
      ];
      tunnel-dns = {
        wantedBy = [ "multi-user.target" ];
        after = [ "wireguard-wg-srv.service" ];
        serviceConfig.ExecStart = lib.concatStringsSep " " [
          "${lib.getExe pkgs.dnsmasq} --keep-in-foreground --pid-file= --no-resolv --no-hosts"
          "--interface=wg-srv --bind-dynamic --except-interface=lo --address=/test/${tunnel.server4}"
        ];
      };
      canary = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = lib.getExe' tools "canary";
      };
    };
  };

  # Reaches the client from an address that is not private.
  nodes.client =
    { nodes, pkgs, ... }:
    let
      httpd = "${lib.getExe pkgs.darkhttpd} ${pkgs.writeTextDir "index.html" "confined"}";
    in
    {
      imports = [ ../../modules ];
      networking.nameservers = lib.mkForce [ nodes.server.networking.primaryIPAddress ];
      environment.etc."provider.conf" = {
        mode = "0400";
        text = ''
          # What a provider hands out, IPv6 and shell commands included.
          [Interface]
          PrivateKey = ${keys.a.private}
          Address = ${tunnel.a4}/32, ${tunnel.a6}/128
          DNS = ${tunnel.server4}, corp.test
          MTU = 1380
          PostUp = touch /run/post-up-ran

          [Peer]
          PublicKey = ${keys.server.public}
          AllowedIPs = 0.0.0.0/0, ::/0
          Endpoint = vpn.provider.example:${port}
          PersistentKeepalive = 5
        '';
      };

      services.vpnConfinement.namespaces.vpn = {
        wireguard.configFile = "/etc/provider.conf";
        publishToLocalhost.tcp = [ 8080 ];
        publishToLan.tcp = [
          {
            port = 8080;
            hostPort = 9090;
          }
        ];
        ingress.fromTunnel.tcp = [ 7000 ];
      };

      systemd.services = {
        # Listens on the namespace's loopback only, as many web UIs do.
        app = {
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
        # Two long connections from the tunnel side.
        sink = {
          wantedBy = [ "multi-user.target" ];
          vpn.enable = true;
          serviceConfig = {
            DynamicUser = true;
            ExecStart = "${lib.getExe pkgs.socat} TCP-LISTEN:7000,fork,reuseaddr SYSTEM:cat";
          };
        };
      };

      # Port changes: one more for the tunnel side, then none.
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
      server = nodes.server.networking.primaryIPAddress;
      client = nodes.client.networking.primaryIPAddress;
    in
    ''
      import json

      def running():
          """The service and the units it depends on. Not app: restrictBind lists the ports in its own unit."""
          return client.succeed("systemctl show -p InvocationID --value sink wireguard-wg0 vpn-confinement-netns@vpn")

      def doctor():
          return json.loads(client.succeed("vpn-confinement-doctor --json || true"))[0]

      server.start()
      server.wait_for_unit("canary.service")
      server.succeed("ip addr add 203.0.113.9/24 dev eth1")
      client.start()

      with subtest("services start before the endpoint's name resolves, without a connection"):
          client.wait_for_unit("app.service")
          client.wait_for_unit("multi-user.target")
          client.wait_until_succeeds("journalctl -u vpn-confinement-endpoints@vpn | grep -q 'cannot resolve vpn.provider.example'")
          assert [p["code"] for p in doctor()["problems"]] == ["endpoint"], doctor()
          client.fail("vpn-confinement-run vpn curl -s --max-time 2 http://${tunnel.server4}:8080")

      with subtest("the endpoint is pinned to what its name resolves to, and moves on from a dead address"):
          server.succeed("printf '%s vpn.provider.example\\n' ${dead} > /run/uplink-hosts; systemctl start uplink-dns")
          client.wait_until_succeeds("ip netns exec vpn wg show wg0 endpoints | grep -q ${dead}:${port}", timeout=60)
          client.succeed("nft list ruleset | grep -q '${dead} . ${port}'")
          server.succeed("printf '%s vpn.provider.example\\n' ${server} > /run/uplink-hosts; systemctl restart uplink-dns")
          client.wait_until_succeeds("ip netns exec vpn wg show wg0 endpoints | grep -q ${server}:${port}", timeout=90)
          client.fail("nft list ruleset | grep -q ${dead}")
          client.wait_until_succeeds("vpn-confinement-run vpn curl -sf --max-time 3 http://${tunnel.server4}:8080 | grep -q canary", timeout=30)
          client.wait_until_succeeds("vpn-confinement-doctor", timeout=30)

      with subtest("the rest of the provider's file is applied, except its commands"):
          client.succeed("ip -n vpn link show wg0 | grep -q 'mtu 1380'")
          client.fail("ip -n vpn -6 addr show dev wg0 | grep -q ${tunnel.a6}")
          client.fail("test -e /run/post-up-ran")
          pid = client.succeed("systemctl show app -p MainPID --value").strip()
          resolv = client.succeed(f"cat /proc/{pid}/root/etc/resolv.conf")
          assert "nameserver ${tunnel.server4}\nsearch corp.test\n" in resolv, resolv
          # The keys are readable by root only, and nowhere in the store.
          client.succeed("test $(stat -c %a /run/vpn-confinement/vpn/wireguard.conf) = 600")
          client.fail("su nobody -s /bin/sh -c 'cat /run/vpn-confinement/vpn/wireguard.conf'")

      with subtest("a command runs in the namespace, unprivileged"):
          run = "vpn-confinement-run vpn"
          client.succeed(f"{run} getent hosts name.test | grep -q ${tunnel.server4}")
          client.succeed(f"{run} ping -c 1 -W 3 ${tunnel.server4}")
          # The server also answers on its uplink address, but only the host
          # reaches it there directly.
          server.succeed("nft 'add table inet uplink; add chain inet uplink seen { type filter hook prerouting priority -300; }; add rule inet uplink seen iifname eth1 tcp dport 8080 counter'")
          client.succeed(f"{run} curl -sf --max-time 3 http://${server}:8080 | grep -q canary")
          server.succeed("nft list table inet uplink | grep -q 'packets 0 '")
          client.succeed("curl -sf --max-time 3 http://${server}:8080 | grep -q canary")
          server.fail("nft list table inet uplink | grep -q 'packets 0 '")
          client.succeed(f"{run} grep -q 'CapEff:.0000000000000000' /proc/self/status")
          assert client.succeed(f"{run} id -u").strip() != "0"
          client.fail(f"{run} test -e /run/dbus/system_bus_socket")
          # Exit status, arguments and standard input arrive unchanged.
          assert client.execute(f"{run} sh -c 'exit 7'")[0] == 7
          assert client.succeed(f"printf in | {run} sh -c 'cat; printf \"%s|\" \"$@\"' - 'a b' '$HOME' '%n'") == "ina b|$HOME|%n|"
          assert client.execute("vpn-confinement-run other true")[0] == 2

      with subtest("published ports reach a service that listens on its own loopback"):
          client.succeed("curl -sf --max-time 3 http://localhost:8080 | grep -qx confined")
          client.succeed("curl -sf --max-time 3 http://127.0.0.1:8080 | grep -qx confined")
          server.succeed("curl -sf --max-time 3 http://${client}:9090 | grep -qx confined")
          # localhost only, private addresses only, and no routing for it.
          server.fail("curl -s --max-time 3 http://${client}:8080")
          client.succeed("ip addr add 203.0.113.1/24 dev eth1")
          server.succeed("ping -c 1 -W 3 203.0.113.1")
          server.fail("curl -s --max-time 3 --interface 203.0.113.9 http://203.0.113.1:9090")
          assert client.succeed("sysctl -n net.ipv4.ip_forward").strip() == "0"
          # The service cannot use the way back.
          client.fail("vpn-confinement-run vpn curl -s --max-time 2 http://${client}:9090")

      with subtest("a policy change keeps the tunnel, the services and allowed connections"):
          before = running()
          talk = lambda name, port: server.succeed(
              f"mkfifo /tmp/{name}; systemd-run --unit {name} $(type -P sh) -c \"exec 3<>/tmp/{name}; exec $(type -P socat) -T 600 STDIO TCP:${tunnel.a4}:{port} <&3 >/tmp/{name}.out\""
          )
          say = lambda name, text: server.succeed(f"echo {text} > /tmp/{name}")
          heard = lambda name, text: f"grep -qx {text} /tmp/{name}.out"
          talk("talk", 7000)
          say("talk", "one")
          server.wait_until_succeeds(heard("talk", "one"), timeout=10)
          server.fail("curl -s --max-time 2 telnet://${tunnel.a4}:7001 </dev/null")

          base = client.succeed("readlink -f /run/current-system").strip()
          switched = client.succeed(f"{base}/specialisation/more/bin/switch-to-configuration test 2>&1")
          assert running() == before, f"services restarted: {switched}"
          assert "7001" in client.succeed("ip netns exec vpn nft list chain inet vpnc input")
          say("talk", "two")
          server.wait_until_succeeds(heard("talk", "two"), timeout=20)
          client.wait_until_succeeds("vpn-confinement-doctor", timeout=30)

      with subtest("a port that is taken away loses its open connections"):
          client.succeed(f"{base}/specialisation/fewer/bin/switch-to-configuration test")
          assert running() == before, "services restarted"
          client.wait_until_succeeds("curl -sf --max-time 3 http://localhost:8080 >/dev/null", timeout=20)
          say("talk", "three")
          server.sleep(5)
          server.fail(heard("talk", "three"))
          # The new host port works at once.
          client.succeed("curl -sf --max-time 3 http://localhost:8088 | grep -qx confined")
          client.succeed("curl -sf --max-time 3 http://localhost:8080 | grep -qx confined")

      with subtest("a broken provider file stops everything and is named by the doctor"):
          client.succeed("echo 'Colour = red' >> /etc/provider.conf")
          client.fail("systemctl restart wireguard-wg0.service")
          client.succeed("journalctl -u vpn-confinement-config@vpn | grep -q 'line 14: Colour is not a known .Peer. setting'")
          client.fail("systemctl is-active app.service")
          assert "vpn-confinement-config@vpn is failed" in doctor()["problems"][0]["message"], doctor()
          client.succeed("sed -i /Colour/d /etc/provider.conf; systemctl start wireguard-wg0.service app.service")
          client.wait_until_succeeds("vpn-confinement-run vpn curl -sf --max-time 3 http://${tunnel.server4}:8080 | grep -q canary", timeout=60)
    '';
}
