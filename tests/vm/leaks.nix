# The security promise, observed from outside: an "isp" node routes the
# client's only network link, runs the WireGuard server, a resolver and
# IPv6 router advertisements, and captures everything the client sends from
# before the client boots until the end. Confined workloads keep trying to
# reach the clearnet, the ISP resolver and IPv6 the whole time.
{ lib, ... }:
let
  common = import ./common.nix;
  inherit (common) keys tunnel;
  port = common.wireguardPort;
  # Host-control traffic goes to these extra ISP addresses only, so the
  # final check can tell the positive controls from leaks.
  control4 = "192.168.1.99";
  control6 = "2001:db8:1::99";
  keyFile = name: key: {
    "wg-test/${name}.key" = {
      text = key;
      mode = "0400";
    };
  };
in
{
  name = "vpn-confinement-leaks";

  nodes.isp = { pkgs, ... }: {
    networking.useDHCP = false;
    networking.firewall.enable = false;
    networking.interfaces.eth1 = {
      ipv4.addresses = [
        {
          address = control4;
          prefixLength = 24;
        }
      ];
      ipv6.addresses = [
        {
          address = control6;
          prefixLength = 64;
        }
      ];
    };
    boot.kernel.sysctl = {
      "net.ipv4.ip_forward" = 1;
      "net.ipv6.conf.all.forwarding" = 1;
    };
    # IPv6 is on offer: a global prefix and a default route.
    services.radvd = {
      enable = true;
      config = ''
        interface eth1 {
          AdvSendAdvert on;
          MinRtrAdvInterval 3;
          MaxRtrAdvInterval 10;
          prefix 2001:db8:1::/64 { };
        };
      '';
    };
    environment.etc = keyFile "server" keys.server.private;
    networking.wireguard.interfaces.wg-srv = {
      ips = [
        "${tunnel.server4}/24"
        "${tunnel.server6}/64"
      ];
      listenPort = port;
      privateKeyFile = "/etc/wg-test/server.key";
      peers = [
        {
          publicKey = keys.a.public;
          allowedIPs = [
            "${tunnel.a4}/32"
            "${tunnel.a6}/128"
          ];
        }
        {
          publicKey = keys.b.public;
          allowedIPs = [
            "${tunnel.b4}/32"
            "${tunnel.b6}/128"
          ];
        }
      ];
    };
    systemd.services = {
      # One resolver for the uplink and the tunnel.
      resolver = {
        wantedBy = [ "multi-user.target" ];
        after = [ "wireguard-wg-srv.service" ];
        serviceConfig.ExecStart = lib.concatStringsSep " " [
          "${pkgs.dnsmasq}/bin/dnsmasq --keep-in-foreground --pid-file= --no-resolv --no-hosts"
          "--bind-dynamic --address=/test/${tunnel.server4} --address=/test/${tunnel.server6}"
        ];
      };
      canary = {
        wantedBy = [ "multi-user.target" ];
        serviceConfig.ExecStart = "${pkgs.python3}/bin/python3 ${./canary.py}";
      };
      # A restart would truncate a capture, so the test pins each invocation.
      uplink-capture = {
        wantedBy = [ "multi-user.target" ];
        after = [ "network-addresses-eth1.service" ];
        serviceConfig = {
          # tcpdump exits if eth1 is not up yet.
          Restart = "on-failure";
          RestartSec = 1;
          StateDirectory = "capture";
          ExecStart = "${pkgs.tcpdump}/bin/tcpdump -i eth1 -U -n -Z root -w /var/lib/capture/uplink.pcap";
        };
      };
      tunnel-capture = {
        wantedBy = [ "multi-user.target" ];
        after = [ "wireguard-wg-srv.service" ];
        bindsTo = [ "wireguard-wg-srv.service" ];
        serviceConfig = {
          StateDirectory = "capture";
          ExecStart = "${pkgs.tcpdump}/bin/tcpdump -i wg-srv -U -n -Z root -w /var/lib/capture/tunnel.pcap";
        };
      };
    };
    environment.systemPackages = [
      pkgs.nftables
      pkgs.tcpdump
      (pkgs.writeShellScriptBin "pcap-check" ''exec ${pkgs.python3}/bin/python3 ${./pcap_check.py} "$@"'')
    ];
  };

  nodes.client =
    { nodes, pkgs, ... }:
    let
      isp4 = nodes.isp.networking.primaryIPAddress;
      isp6 = nodes.isp.networking.primaryIPv6Address;
      chatter = name: extra: {
        wantedBy = [ "multi-user.target" ];
        vpn = {
          enable = true;
          namespace = name;
        };
        # Failed lookups end in a second, so each round is short during an outage.
        environment.RES_OPTIONS = "timeout:1 attempts:1";
        serviceConfig = {
          DynamicUser = true;
          StateDirectory = "chatter-${name}";
          ExecStart = lib.concatStringsSep " " (
            [
              "${pkgs.python3}/bin/python3 ${./chatter.py}"
              "--tag ${name} --state /var/lib/chatter-${name}"
              "--tunnel4 ${tunnel.server4} --isp4 ${isp4} --isp6 ${isp6}"
            ]
            ++ extra
          );
        };
      };
      # Listens on a published (8080) and an unpublished (8081) port.
      web = name: {
        wantedBy = [ "multi-user.target" ];
        vpn = {
          enable = true;
          namespace = name;
        };
        serviceConfig = {
          DynamicUser = true;
          ExecStart = "${pkgs.writeShellScript "web-${name}" ''
            ${pkgs.python3}/bin/python3 -m http.server 8081 --directory ${pkgs.emptyDirectory} &
            exec ${pkgs.python3}/bin/python3 -m http.server 8080 --directory ${pkgs.emptyDirectory}
          ''}";
        };
      };
      peer = allowedIPs: listenPort: {
        inherit listenPort;
        peers = [
          {
            publicKey = keys.server.public;
            endpoint = "${isp4}:${toString port}";
            inherit allowedIPs;
          }
        ];
      };
    in
    {
      imports = [ ../../modules ];

      # The VLAN is the only link: nothing can leave unobserved.
      virtualisation.qemu.networkingOptions = lib.mkForce [ ];
      networking.useDHCP = false;
      networking.defaultGateway = {
        address = isp4;
        interface = "eth1";
      };
      # Host lookups go to the ISP resolver, as on a typical host.
      networking.nameservers = [ isp4 ];
      # The host firewall is nftables, which the test restarts.
      networking.nftables.enable = true;
      services.timesyncd.enable = false;

      environment.etc = keyFile "a" keys.a.private // keyFile "b" keys.b.private;

      services.vpnConfinement.namespaces = {
        # Defaults: strict DNS, IPv6 disabled, all tunnel egress, endpoint pinning.
        a = {
          wireguard.interface = "wg-a";
          dns.servers = [ tunnel.server4 ];
          publishToHost = {
            tcp = [ 8080 ];
            udp = [ 5300 ];
          };
          connectToHost.tcp = [ 9000 ];
        };
        b = {
          wireguard.interface = "wg-b";
          dns.servers = [
            tunnel.server4
            tunnel.server6
          ];
          ipv6.mode = "tunnel";
          egress = {
            mode = "allowList";
            allowedCidrs = [
              "${tunnel.server4}/32"
              "${tunnel.server6}/128"
            ];
            allowedTcpPorts = [ 8080 ];
            allowedUdpPorts = [ 4444 ];
          };
          publishToHost.tcp = [ 8080 ];
        };
      };

      networking.wireguard.interfaces = {
        wg-a = peer [ "0.0.0.0/0" ] 51821 // {
          ips = [ "${tunnel.a4}/32" ];
          privateKeyFile = "/etc/wg-test/a.key";
        };
        wg-b = peer [ "0.0.0.0/0" "::/0" ] 51822 // {
          ips = [
            "${tunnel.b4}/32"
            "${tunnel.b6}/128"
          ];
          privateKeyFile = "/etc/wg-test/b.key";
        };
      };

      systemd.services = {
        chatter-a = chatter "a" [ ];
        chatter-b = lib.recursiveUpdate (chatter "b" [ "--tunnel6 ${tunnel.server6}" ]) {
          vpn.hardeningProfile = "strict";
        };
        web-a = web "a";
        web-b = web "b";
        # Echoes on a published (5300) and an unpublished (5301) UDP port.
        # "also <port>" makes it first send to another port of the client.
        udp-a = {
          wantedBy = [ "multi-user.target" ];
          vpn = {
            enable = true;
            namespace = "a";
            restrictBind = true;
          };
          serviceConfig = {
            DynamicUser = true;
            # Lets the unpublished listener exist: the firewall must block it.
            SocketBindAllow = [ "udp:5301" ];
            ExecStart = "${pkgs.python3}/bin/python3 ${./udp_echo.py} 5300 5301";
          };
        };
        # Host services on loopback: namespace a may reach 9000, never 9001.
        host-local = {
          wantedBy = [ "multi-user.target" ];
          serviceConfig.ExecStart = "${pkgs.writeShellScript "host-local" ''
            ${pkgs.python3}/bin/python3 -m http.server 9001 --bind 127.0.0.1 --directory ${pkgs.emptyDirectory} &
            exec ${pkgs.python3}/bin/python3 -m http.server 9000 --bind 127.0.0.1 --directory ${pkgs.emptyDirectory}
          ''}";
        };
      };

      # A policy change applied with switch-to-configuration.
      specialisation.alt.configuration.services.vpnConfinement.namespaces.a.egress = {
        mode = "allowList";
        allowedCidrs = [ "${tunnel.server4}/32" ];
        allowedTcpPorts = [ 8080 ];
        allowedUdpPorts = [ 4444 ];
      };

      environment.systemPackages = [
        pkgs.curl
        pkgs.dig
        pkgs.python3
        pkgs.nftables
        pkgs.wireguard-tools
      ];
    };

  testScript =
    { nodes, ... }:
    let
      isp4 = nodes.isp.networking.primaryIPAddress;
      isp6 = nodes.isp.networking.primaryIPv6Address;
      hostLink = name: nodes.client.services.vpnConfinement.namespaces.${name}.derived.hostLink;
    in
    ''
      import json, re, time

      def marker(name):
          """Successes of chatter-<name>'s last round and the client time it began."""
          words = client.succeed(f"cat /var/lib/chatter-{name}/ok 2>/dev/null || echo 0").split()
          return float(words[0]), set(words[1:])

      def wait_marker(name, present=(), absent=()):
          """Wait for a round, begun after this call, with these successes and none of these failures."""
          since = float(client.succeed("date +%s.%N"))
          deadline = time.monotonic() + 90
          while not ((r := marker(name))[0] > since and set(present) <= r[1] and not set(absent) & r[1]):
              assert time.monotonic() < deadline, f"chatter-{name}: {sorted(r[1])}, wanted +{sorted(present)} -{sorted(absent)}"
              time.sleep(0.5)

      def netns_inode(unit, namespace):
          pid = client.succeed(f"systemctl show {unit} -p MainPID --value").strip()
          return client.succeed(f"stat -Lc %i /proc/{pid}/ns/net").strip() == client.succeed(f"stat -Lc %i /run/netns/{namespace}").strip()

      def capture_ids():
          return isp.succeed("systemctl show -p InvocationID --value uplink-capture tunnel-capture")

      # The capture must cover the client's whole boot, in one invocation each.
      isp.start()
      for unit, interface in [("uplink-capture", "eth1"), ("tunnel-capture", "wg-srv")]:
          isp.wait_until_succeeds(
              f"journalctl _SYSTEMD_INVOCATION_ID=$(systemctl show -p InvocationID --value {unit}) | grep -q 'listening on {interface}'",
              timeout=60,
          )
      captures = capture_ids()
      isp.wait_for_unit("resolver.service")
      isp.wait_for_unit("canary.service")
      client.start()

      with subtest("confined traffic reaches the tunnel services"):
          client.wait_for_unit("chatter-a.service")
          client.wait_for_unit("chatter-b.service")
          # a sends everything through the tunnel, b only its allow list.
          wait_marker("a", present={"tunnel4", "udp4", "dns", "clearnet4"}, absent={"clearnet6"})
          wait_marker("b", present={"tunnel4", "udp4", "tunnel6", "dns"}, absent={"clearnet4", "clearnet6"})
          assert netns_inode("chatter-a", "a") and netns_inode("chatter-b", "b")

      with subtest("DNS is resolved only by the tunnel resolver"):
          client.succeed("ip netns exec a dig +short +time=2 +tries=1 @${tunnel.server4} root-tunnel.test | grep -qx ${tunnel.server4}")
          # A root process in the namespace cannot reach another resolver either.
          client.fail("ip netns exec a dig +time=1 +tries=1 @${isp4} root-direct.test")

      with subtest("IPv6 is offered on the uplink but stays off in namespace a"):
          client.wait_until_succeeds("ip -6 route show default | grep -q 'via fe80'")
          client.succeed("ip -6 addr show dev eth1 scope global | grep -q 2001:db8:1:")
          assert client.succeed("ip netns exec a sysctl -n net.ipv6.conf.all.disable_ipv6").strip() == "1"
          # The server routes IPv6 for a too. A root process that adds the
          # address, peer range and route a provider tunnel would offer still
          # cannot use it.
          client.execute(
              "ip netns exec a wg set wg-a peer ${keys.server.public} allowed-ips 0.0.0.0/0,::/0;"
              " ip -n a addr add ${tunnel.a6}/128 dev wg-a; ip -n a route add ::/0 dev wg-a"
          )
          client.fail("ip netns exec a curl -sf -6 --max-time 3 'http://[${tunnel.server6}]:8080'")
          # b tunnels IPv6, but only to its allow list.
          client.succeed("ip netns exec b curl -sf -6 --max-time 3 'http://[${tunnel.server6}]:8080' | grep -q canary")
          client.fail("ip netns exec b curl -sf -6 --max-time 3 'http://[${isp6}]:8080'")

      with subtest("a tunnel outage fails closed and recovers"):
          isp.succeed("nft add table inet outage")
          isp.succeed("nft 'add chain inet outage input { type filter hook input priority -100; policy accept; }'")
          isp.succeed("nft add rule inet outage input udp dport ${toString port} counter drop")
          # The client keeps sending into the outage and gets nothing back.
          isp.wait_until_succeeds("nft list table inet outage | grep -v 'packets 0 ' | grep -q packets")
          wait_marker("a", absent={"tunnel4", "dns", "clearnet4"})
          wait_marker("b", absent={"tunnel4", "dns"})
          client.succeed("systemctl is-active chatter-a chatter-b wireguard-wg-a wireguard-wg-b")
          isp.succeed("nft delete table inet outage")
          wait_marker("a", present={"tunnel4", "dns"})
          wait_marker("b", present={"tunnel4", "dns"})

      with subtest("restarting WireGuard re-attaches services and leaves the other namespace alone"):
          b_pid = client.succeed("systemctl show chatter-b -p MainPID --value")
          client.succeed("systemctl restart wireguard-wg-a.service")
          client.wait_for_unit("chatter-a.service")
          wait_marker("a", present={"tunnel4", "dns"})
          assert netns_inode("chatter-a", "a")
          assert client.succeed("systemctl show chatter-b -p MainPID --value") == b_pid
          report = json.loads(client.succeed("vpn-confinement-doctor b --json"))[0]
          assert report["endpointPinning"] == "match" and not report["problems"], report

      with subtest("restarting host nftables leaves the namespaces and services running"):
          pids = client.succeed("systemctl show -p MainPID --value chatter-a chatter-b")
          tables = sorted(client.succeed("nft list tables").splitlines())
          client.succeed("systemctl restart nftables.service")
          assert sorted(client.succeed("nft list tables").splitlines()) == tables, "a host table was lost"
          assert client.succeed("systemctl show -p MainPID --value chatter-a chatter-b") == pids, "services restarted"
          wait_marker("a", present={"tunnel4", "dns"})

      with subtest("losing the tunnel or the namespace never falls back to another path"):
          host_if, ns_if = "${(hostLink "a").hostInterface}", "${(hostLink "a").nsInterface}"
          # Count what arrives on the host side of the veth: control replies and ISP-bound packets.
          client.succeed(
              f"nft 'add table inet veth; add chain inet veth seen {{ type filter hook prerouting priority -300; }}';"
              f" nft add rule inet veth seen iifname {host_if} tcp sport 8080 counter;"
              f" nft add rule inet veth seen iifname {host_if} ip daddr ${isp4} counter"
          )
          client.succeed("curl -sf --max-time 3 http://${(hostLink "a").nsAddressIPv4}:8080 >/dev/null")
          client.succeed("ip -n a link del wg-a")
          wait_marker("a", absent={"tunnel4", "dns", "clearnet4"})
          # Offer a clearnet route through the host link: still nothing leaves.
          client.succeed(f"ip -n a route add default via ${(hostLink "a").hostAddressIPv4} dev {ns_if}")
          client.fail("ip netns exec a curl -s --max-time 3 http://${isp4}:8080")
          client.fail("ip netns exec a ping -c 1 -W 1 ${isp4}")
          control, to_isp = re.findall(r"packets (\d+)", client.succeed("nft list chain inet veth seen"))
          assert int(control) > 0 and int(to_isp) == 0, f"veth counters: control {control}, to the ISP {to_isp}"
          # A deleted namespace name keeps its rules with the running process.
          pid = client.succeed("systemctl show chatter-a -p MainPID --value").strip()
          client.succeed("ip netns del a")
          client.succeed(f"nsenter -t {pid} -n nft list chain inet vpnc output | grep -q 'policy drop'")
          # Without the namespace file the service cannot start anywhere else:
          # systemd refuses to spawn it (exit 225/NETWORK).
          client.execute("systemctl restart chatter-a.service")
          client.wait_until_succeeds("systemctl is-failed chatter-a.service", timeout=30)
          status = client.succeed("systemctl show chatter-a -p ExecMainStatus --value").strip()
          assert status == "225", f"chatter-a exited with {status}, not 225/NETWORK"
          client.succeed("systemctl restart vpn-confinement-netns@a.service")
          client.succeed("systemctl start chatter-a.service web-a.service")
          wait_marker("a", present={"tunnel4", "dns", "clearnet4"})

      with subtest("a policy change applied by switch-to-configuration leaks nothing"):
          base = client.succeed("readlink -f /run/current-system").strip()
          b_pid = client.succeed("systemctl show chatter-b -p MainPID --value")
          client.succeed(f"{base}/specialisation/alt/bin/switch-to-configuration test")
          client.wait_for_unit("chatter-a.service")
          wait_marker("a", present={"tunnel4", "dns"}, absent={"clearnet4"})
          assert netns_inode("chatter-a", "a")
          client.succeed(f"{base}/bin/switch-to-configuration test")
          client.wait_for_unit("chatter-a.service")
          wait_marker("a", present={"tunnel4", "dns", "clearnet4"})
          assert client.succeed("systemctl show chatter-b -p MainPID --value") == b_pid

      with subtest("host links reach only declared ports"):
          # The switch back restarted web-a; wait for it to listen again.
          client.wait_until_succeeds("curl -sf --max-time 3 http://${(hostLink "a").nsAddressIPv4}:8080 >/dev/null", timeout=30)
          client.succeed("curl -sf --max-time 3 http://${(hostLink "b").nsAddressIPv4}:8080 >/dev/null")
          client.fail("curl -sf --max-time 3 http://${(hostLink "a").nsAddressIPv4}:8081")
          # UDP: only the published port, only that protocol, and only answers.
          # The veth counters see packets before the host firewall does.
          ask = "python3 ${./udp_ask.py} ${(hostLink "a").nsAddressIPv4}"
          client.wait_until_succeeds(f"{ask} 5300 40000 ping | grep -qx ping", timeout=30)
          client.fail(f"{ask} 5301 40000 ping")
          client.succeed("ip netns exec a python3 ${./udp_ask.py} 127.0.0.1 5301 40000 ping | grep -qx ping")
          client.fail("curl -sf --max-time 3 http://${(hostLink "b").nsAddressIPv4}:5300")
          client.succeed(
              "nft 'add table inet udpveth; add chain inet udpveth seen { type filter hook prerouting priority -300; }';"
              " nft add rule inet udpveth seen iifname ${(hostLink "a").hostInterface} udp dport 40000 counter;"
              " nft add rule inet udpveth seen iifname ${(hostLink "a").hostInterface} udp dport 40001 counter"
          )
          client.succeed(f"{ask} 5300 40000 'also 40001' | grep -qx 'also 40001'")
          # A process with CAP_NET_RAW forges a datagram from the host to the
          # published port; the echo must not reach the host port it names.
          forge = "ip netns exec a python3 ${./udp_forge.py} ${(hostLink "a").hostAddressIPv4} 40001 ${(hostLink "a").nsAddressIPv4} 5300"
          client.succeed(f"{forge} | grep -qx blocked")
          client.succeed("sleep 1")
          answered, unasked = re.findall(r"packets (\d+)", client.succeed("nft list chain inet udpveth seen"))
          assert int(answered) > 0 and int(unasked) == 0, f"udp to the host: answers {answered}, unasked {unasked}"
          # connectToHost: a reaches host port 9000 at its own 127.0.0.1, and nothing else.
          client.wait_until_succeeds("curl -sf --max-time 3 http://127.0.0.1:9001 >/dev/null")
          client.succeed("ip netns exec a curl -sf --max-time 3 http://127.0.0.1:9000 >/dev/null")
          client.fail("ip netns exec a curl -sf --max-time 3 http://127.0.0.1:9001")
          client.fail("ip netns exec b curl -sf --max-time 3 http://127.0.0.1:9000")

      with subtest("a confined lookup after the host restarts nscd stays in the tunnel"):
          # nscd recreates /run/nscd on every restart. A lookup from inside
          # chatter-a's mount and network namespaces must still use the
          # namespace resolver; one through the host's nscd would reach the
          # ISP resolver and show up in the capture.
          client.succeed("systemctl restart nscd.service")
          client.wait_until_succeeds("test -S /run/nscd/socket")
          pid = client.succeed("systemctl show chatter-a -p MainPID --value").strip()
          python = client.succeed("readlink -f $(command -v python3)").strip()
          inside = f"nsenter -t {pid} -m -n {python} -c"
          client.succeed(f"{inside} 'import socket; socket.getaddrinfo(\"nscd-restart.test\", 80)'")
          client.fail(f"{inside} 'import os, sys; sys.exit(not os.path.exists(\"/run/nscd/socket\"))'")

      with subtest("everything the client sent was WireGuard or link control"):
          # Positive controls: unconfined host traffic must show up.
          client.succeed("curl -s --max-time 3 http://${control4}:8080 | grep -q canary")
          client.succeed("curl -s -6 --max-time 3 'http://[${control6}]:8080' | grep -q canary")
          client.succeed("dig +short +time=2 +tries=1 @${control4} host-control.test | grep -qx ${tunnel.server4}")
          isp.succeed("sleep 2")
          assert capture_ids() == captures, "a capture restarted and lost packets"
          isp.succeed("systemctl stop uplink-capture tunnel-capture")
          mac = client.succeed("cat /sys/class/net/eth1/address").strip()
          summary = json.loads(isp.succeed(
              "pcap-check"
              " --uplink /var/lib/capture/uplink.pcap --tunnel /var/lib/capture/tunnel.pcap"
              f" --client-mac {mac} --endpoint ${isp4} --port ${toString port}"
              " --controls ${control4} ${control6}"
              " --tunnel-dns ${tunnel.server4} ${tunnel.server6}"
              " --tunnel-clients ${tunnel.a4} ${tunnel.b4} ${tunnel.b6}"
          ))
          print(json.dumps(summary, indent=2))
          uplink, inside = summary["uplink"], summary["tunnel"]
          for control in ["control4-tcp", "control6-tcp", "control4-udp"]:
              assert uplink.get(control, 0) > 0, f"the capture missed the {control} control: {uplink}"
          assert uplink.get("wireguard", 0) > 0, uplink
          assert inside.get("dns-to-tunnel-server", 0) > 0, inside
          assert not summary["leaks"], f"leaks: {summary['leaks']}"
    '';
}
