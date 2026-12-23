# Service-side behavior on one machine: what a confined service can see and
# do, socket activation and host publishing, the doctor, and the examples.
# The WireGuard server runs on the same VM (loopback-peer.nix).
{ lib, ... }:
let
  common = import ../common.nix;
  inherit (common) tunnel;
  peer = key: _interface: {
    privateKeyFile = "/etc/wg-test/${key}.key";
    peers = [
      {
        publicKey = common.keys.server.public;
        endpoint = "127.0.0.1:${toString common.wireguardPort}";
        allowedIPs = [ "0.0.0.0/0" ];
      }
    ];
  };
in
{
  name = "vpn-confinement-services";

  nodes.machine =
    { pkgs, ... }:
    let
      probeCommand = lib.getExe' (pkgs.callPackage ../tools/package.nix { }) "probe";
      probe = namespace: executable: extra: {
        wantedBy = [ "multi-user.target" ];
        vpn = {
          enable = true;
          inherit namespace;
        }
        // extra;
        serviceConfig = {
          StateDirectory = "%N";
          ExecStart = "${executable} /var/lib/%N ${tunnel.server4}\n";
        };
      };
    in
    {
      imports = [
        ../../modules
        ../../examples/qbittorrent.nix
        ../../examples/transmission.nix
        ./loopback-peer.nix
      ];

      # A host resolver that rewrites its files while services run.
      services.resolved.enable = true;

      # The WireGuard peer on this VM already listens on 8080.
      services.qbittorrent.webuiPort = 8085;
      services.transmission.extraFlags = [
        "--peerport"
        "\${PEER_PORT}"
      ];

      users.users.alice = {
        isNormalUser = true;
        uid = 1000;
        linger = true;
      };

      services.vpnConfinement.namespaces = {
        # Every service check: non-root, no capabilities, verified commands.
        apps = {
          wireguard.interface = "wg-apps";
          servicePolicy = "enforced";
          dns.servers = [ tunnel.server4 ];
          publishToHost.tcp = [ 18080 ];
        };
        rooty = {
          wireguard.interface = "wg-root";
          dns.servers = [ tunnel.server4 ];
        };
      };
      networking.wireguard.interfaces = {
        wg-apps = peer "a" "wg-apps" // {
          ips = [ "${tunnel.a4}/32" ];
        };
        wg-root = peer "b" "wg-root" // {
          ips = [ "${tunnel.b4}/32" ];
        };
      };

      systemd.services = {
        # Quoted executables pass enforced command verification.
        probe = lib.recursiveUpdate (probe "apps" "'${probeCommand}'" { hardeningProfile = "strict"; }) {
          serviceConfig.DynamicUser = true;
        };
        # Readiness goes through the service manager's notify socket.
        probe-baseline = lib.recursiveUpdate (probe "apps" "\"${probeCommand}\"" { }) {
          serviceConfig = {
            DynamicUser = true;
            Type = "notify";
          };
        };
        # The documented root exception still cannot reach the service manager.
        probe-root = lib.recursiveUpdate (probe "rooty" probeCommand { allowRoot = true; }) {
          serviceConfig.User = "root";
        };
        # A login user (a warning in balanced) whose user manager runs on the host.
        probe-login = lib.recursiveUpdate (probe "rooty" probeCommand { }) {
          requires = [ "user@1000.service" ];
          after = [ "user@1000.service" ];
          serviceConfig.User = "alice";
        };
        echo = {
          vpn = {
            enable = true;
            namespace = "apps";
          };
          serviceConfig = {
            DynamicUser = true;
            # Accepts on the listening socket that systemd passes as fd 3.
            ExecStart = "${lib.getExe pkgs.socat} ACCEPT-FD:3,fork EXEC:'${lib.getExe' pkgs.coreutils "echo"} namespace-listener'";
          };
        };
        # The examples rely on the default namespace; this VM has four.
        transmission.vpn.namespace = "downloads";
        # As the recipe passes a forwarded port, here with its first value.
        transmission.environment.PEER_PORT = "51414";
        qbittorrent.vpn.namespace = "torrents";
        # Provider files and RPC credentials for the examples.
        example-secrets = {
          before = [
            "vpn-confinement-config-file@downloads.service"
            "vpn-confinement-config-file@torrents.service"
            "transmission.service"
          ];
          requiredBy = [
            "vpn-confinement-config-file@downloads.service"
            "vpn-confinement-config-file@torrents.service"
            "transmission.service"
          ];
          serviceConfig = {
            Type = "oneshot";
            RemainAfterExit = true;
          };
          script = ''
            umask 077
            mkdir -p /var/lib/vpn-confinement
            for name in downloads torrents; do
              cat > "/var/lib/vpn-confinement/$name.conf" <<CONFIG
            [Interface]
            PrivateKey = $(${lib.getExe pkgs.wireguard-tools} genkey)
            Address = 10.0.0.2/32
            DNS = ${tunnel.server4}
            [Peer]
            PublicKey = ${common.keys.server.public}
            AllowedIPs = 0.0.0.0/0, ::/0
            Endpoint = 192.0.2.1:51820
            CONFIG
            done
            printf '%s' '{"rpc-username":"test-user","rpc-password":"test-password"}' \
              > /var/lib/vpn-confinement/transmission-rpc.json
          '';
        };
      };
      systemd.sockets.echo = {
        wantedBy = [ "sockets.target" ];
        vpn = {
          enable = true;
          namespace = "apps";
        };
        listenStreams = [ "0.0.0.0:18080" ];
      };

      environment.systemPackages = [
        pkgs.curl
        pkgs.jq
        pkgs.netcat-openbsd
        pkgs.nftables
        pkgs.wireguard-tools
      ];
    };

  testScript =
    { nodes, ... }:
    let
      apps = nodes.machine.services.vpnConfinement.namespaces.apps.derived.hostLink;
    in
    ''
      import json

      def report(unit):
          machine.wait_until_succeeds(f"test -s /var/lib/{unit}/report.json")
          return json.loads(machine.succeed(f"cat /var/lib/{unit}/report.json"))

      def doctor(namespace):
          return json.loads(machine.succeed(f"vpn-confinement-doctor {namespace} --json || true"))[0]

      def attached(unit, namespace):
          pid = machine.succeed(f"systemctl show {unit} -p MainPID --value").strip()
          return machine.succeed(f"stat -Lc %i /proc/{pid}/ns/net") == machine.succeed(f"stat -Lc %i /run/netns/{namespace}")

      machine.wait_for_unit("multi-user.target")
      probes = ["probe", "probe-baseline", "probe-root", "probe-login"]
      for unit in probes:
          machine.wait_for_unit(f"{unit}.service")
      try:
          machine.wait_until_succeeds("jq -e .tunnel /var/lib/probe/report.json", timeout=90)
      except Exception:
          print(machine.execute(
              "cat /var/lib/probe/report.json; ip netns exec apps wg show; wg show wg-peer;"
              " ip rule; ip route show table all; nft list ruleset; journalctl -u probe -u 'vpn-confinement*' --no-pager"
          )[1])
          raise

      with subtest("a confined service runs unprivileged and works through the tunnel"):
          for unit in ["probe", "probe-baseline"]:
              r = report(unit)
              assert r["uid"] != 0 and r["user"], r
              assert r["noNewPrivs"] == "1", r
              assert int(r["capEff"], 16) == 0 and int(r["capBnd"], 16) == 0, r
              assert not r["packetSocket"], r
              assert r["resolved"] == ["${tunnel.server4}"], r
              assert attached(unit, "apps")

      with subtest("confined services cannot reach host IPC or see host processes"):
          # Positive control: each endpoint exists on the host, and alice's
          # user manager runs there under her uid.
          machine.succeed(
              "test -S /run/systemd/private && test -S /run/dbus/system_bus_socket && test -S /run/nscd/socket"
              " && test -S /run/systemd/resolve/io.systemd.Resolve && test -S /nix/var/nix/daemon-socket/socket"
              " && test -d /run/systemd/report && test -S /run/user/1000/systemd/private"
          )
          machine.succeed("pgrep -u alice -x systemd")
          for unit in probes:
              r = report(unit)
              for endpoint in ["serviceManager", "systemBus", "nscd", "resolvedVarlink", "systemdRun", "nixDaemon", "systemdReport", "userManager"]:
                  assert not r[endpoint], f"{unit} reached {endpoint}: {r}"
              assert not r["otherProcesses"], f"{unit} sees other processes: {r['otherProcesses']}"
          assert report("probe-root")["uid"] == 0 and report("probe-login")["user"] == "alice"

      with subtest("host daemons that recreate their sockets stay unreachable"):
          # nscd removes /run/nscd on every restart, and a container engine
          # can start after the service. Neither may appear in a running
          # service's /run.
          inode = machine.succeed("stat -c %i /run/nscd")
          machine.succeed("systemctl restart nscd.service")
          machine.wait_until_succeeds("test -S /run/nscd/socket")
          assert machine.succeed("stat -c %i /run/nscd") != inode, "nscd kept its runtime directory"
          machine.succeed("systemd-run --unit fake-docker nc -lkU /run/docker.sock")
          # Writable by every user, so only the private /run can keep it out.
          machine.wait_until_succeeds("test -S /run/docker.sock && chmod 666 /run/docker.sock")
          since = machine.succeed("date +%s.%N").strip()
          for unit in probes:
              machine.wait_until_succeeds(f"jq -e '.time > {since}' /var/lib/{unit}/report.json")
              r = report(unit)
              for endpoint in ["systemBus", "nscd", "containerEngine"]:
                  assert not r[endpoint], f"{unit} reached {endpoint} after it was recreated: {r}"

      with subtest("confined services still log and report readiness"):
          # probe-baseline (Type=notify) became active above only through READY=1.
          for unit in probes:
              for line in ["probe-stdout", "probe-syslog"]:
                  machine.wait_until_succeeds(f"journalctl -b -u {unit} -o cat | grep -qx {line}", timeout=10)

      with subtest("the namespace resolver survives host resolver rewrites"):
          machine.succeed("resolvectl domain eth1 rewrite.test; resolvectl dns eth1 192.0.2.53")
          machine.wait_until_succeeds("grep -q 192.0.2.53 /run/systemd/resolve/resolv.conf")
          since = machine.succeed("date +%s.%N").strip()
          machine.wait_until_succeeds(f"jq -e '.time > {since}' /var/lib/probe/report.json")
          r = report("probe")
          assert "nameserver ${tunnel.server4}" in r["resolvConf"], r["resolvConf"]
          assert r["resolved"] == ["${tunnel.server4}"], r

      with subtest("socket activation listens in the namespace and is published to the host"):
          machine.wait_for_unit("echo.socket")
          machine.succeed("ip netns exec apps ss -ltn | grep -q ':18080 '")
          machine.fail("ss -ltn | grep -q ':18080 '")
          machine.succeed("nc -w 3 ${apps.nsAddressIPv4} 18080 | grep -q namespace-listener")
          assert attached("echo", "apps")

      with subtest("vpn-confinement-run confines one command like a service"):
          run = "vpn-confinement-run apps"
          machine.succeed(f"{run} grep -q 'CapEff:.0000000000000000' /proc/self/status")
          assert machine.succeed(f"{run} id -u").strip() != "0"
          machine.fail(f"{run} test -e /run/dbus/system_bus_socket")
          # Exit status, arguments and standard input arrive unchanged.
          assert machine.execute(f"{run} sh -c 'exit 7'")[0] == 7
          assert machine.succeed(f"printf in | {run} sh -c 'cat; printf \"%s|\" \"$@\"' - 'a b' '$HOME' '%n'") == "ina b|$HOME|%n|"
          machine.succeed(f"script -qec '{run} test -t 1' /dev/null")
          # The command ends with the caller.
          for signal in ["HUP", "INT", "TERM"]:
              assert machine.execute(f"timeout -k 30 -s {signal} 3 {run} sleep 4321")[0] == 124
              machine.fail("pgrep -fx '[^ ]*sleep 4321'")
          status, output = machine.execute("vpn-confinement-run other true 2>&1")
          assert status == 2 and "choose one of: apps, downloads, rooty, torrents" in output, output
          # Starts a stopped tunnel, and waits for its routes.
          machine.succeed("systemctl stop wireguard-wg-apps vpn-confinement-endpoint-pinning@apps vpn-confinement-netns@apps")
          machine.succeed(f"{run} grep -q wg-apps /proc/net/route")
          machine.succeed("systemctl is-active wireguard-wg-apps.service")
          # The services stopped with the tunnel, socat with an error status.
          machine.succeed("systemctl reset-failed echo; systemctl start probe probe-baseline echo.socket")
          machine.wait_until_succeeds("vpn-confinement-doctor apps", timeout=60)

      with subtest("the doctor reports health and detects tampering"):
          healthy = doctor("apps")
          assert not healthy["problems"] and healthy["firewall"] == "match", healthy
          assert healthy["services"]["probe"]["processAttached"], healthy
          machine.succeed("ip netns exec apps nft insert rule inet vpnc output accept")
          assert [p["code"] for p in doctor("apps")["problems"]] == ["firewall"]
          machine.succeed("systemctl restart wireguard-wg-apps.service")
          # Healthy again once every wanted service in the namespace is back.
          machine.wait_until_succeeds("vpn-confinement-doctor apps", timeout=60)
          machine.succeed("ip netns exec apps wg set wg-apps peer ${common.keys.server.public} remove")
          assert "peers" in [p["code"] for p in doctor("apps")["problems"]]
          machine.succeed("systemctl restart wireguard-wg-apps.service")

      with subtest("the Transmission example serves its RPC on localhost"):
          machine.wait_for_unit("transmission.service")
          rpc = "http://127.0.0.1:9091/transmission/rpc"
          machine.wait_until_succeeds(f"curl -s -o /dev/null -w '%{{http_code}}' {rpc} | grep -qx 401")
          machine.succeed(f"curl -s -u test-user:test-password -D /tmp/headers {rpc} >/dev/null")
          session = machine.succeed("awk 'tolower($1) == \"x-transmission-session-id:\" {gsub(/\\r/, \"\"); print $2}' /tmp/headers").strip()
          machine.succeed(
              f"curl -sf -u test-user:test-password -H 'X-Transmission-Session-Id: {session}'"
              f" -d '{{\"method\":\"session-get\"}}' {rpc} | jq -e '.result == \"success\"'"
          )
          machine.wait_until_succeeds("ip netns exec downloads ss -ltnp | grep ':51414 ' | grep -q transmission", timeout=30)
          example = doctor("downloads")
          assert example["services"]["transmission"]["processAttached"], example
          # The daemon runs under its own RootDirectory; its /run is still private.
          pid = machine.succeed("systemctl show transmission -p MainPID --value").strip()
          ls = machine.succeed("dirname $(readlink -f $(command -v ls))").strip() + "/ls"
          seen = machine.succeed(f"nsenter -t {pid} -m -r {ls} -A /run").split()
          assert "systemd" in seen and not {"dbus", "nscd", "user"} & set(seen), f"transmission sees the host's /run: {seen}"
          machine.succeed("systemctl restart wireguard-wg-downloads.service")
          machine.wait_for_unit("transmission.service")
          machine.wait_until_succeeds(f"curl -s -o /dev/null -w '%{{http_code}}' {rpc} | grep -qx 401")

      with subtest("the qBittorrent example accepts browser logins on localhost"):
          ui = "http://localhost:8085"
          machine.wait_until_succeeds(f"curl -sf -o /dev/null {ui}/")
          password = machine.succeed("journalctl -u qbittorrent -o cat | grep -o 'session: .*' | cut -c10-").strip()
          # A browser sends Origin; qBittorrent compares it with Host.
          login = f"curl -sf -o /dev/null -d username=admin -d password={password} {ui}/api/v2/auth/login"
          machine.succeed(f"{login} -H 'Origin: {ui}'")
          machine.fail(f"{login} -H 'Origin: http://other.test'")
          assert doctor("torrents")["services"]["qbittorrent"]["processAttached"]
    '';
}
