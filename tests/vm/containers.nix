# Podman containers in a namespace: network, resolver and lifecycle. The image
# comes from the store, so the test needs no registry.
_:
let
  common = import ../common.nix;
  inherit (common) tunnel;
in
{
  name = "vpn-confinement-containers";

  nodes.provider = { pkgs, ... }: {
    imports = [ ./provider.nix ];
    environment.systemPackages = [ pkgs.curl ];
    # What a leak would reach: a service on the client's own network.
    networking.firewall.enable = false;
  };

  nodes.client = { nodes, pkgs, ... }: {
    imports = [ ../../modules ];
    virtualisation.diskSize = 4096;
    environment = {
      etc."provider.conf" = {
        mode = "0400";
        text = common.providerFile nodes.provider.networking.primaryIPAddress;
      };
      systemPackages = [ pkgs.curl ];
    };
    services.vpnConfinement.namespaces.vpn = {
      wireguard.configFile = "/etc/provider.conf";
      publishToLocalhost.tcp = [ 8090 ];
    };
    virtualisation.oci-containers = {
      backend = "podman";
      containers.web = {
        image = "web:test";
        imageFile = pkgs.dockerTools.buildImage {
          name = "web";
          tag = "test";
          copyToRoot = pkgs.buildEnv {
            name = "web-root";
            paths = [
              pkgs.busybox
              pkgs.curl
              (pkgs.writeTextDir "www/index.html" "contained")
            ];
          };
        };
        cmd = [
          "httpd"
          "-f"
          "-p"
          "127.0.0.1:8090"
          "-h"
          "/www"
        ];
        vpn.enable = true;
      };
    };
  };

  testScript =
    { nodes, ... }:
    let
      provider = nodes.provider.networking.primaryIPAddress;
      client = nodes.client.networking.primaryIPAddress;
    in
    ''
      import json

      def doctor():
          return json.loads(client.succeed("vpn-confinement-doctor --json || true"))[0]

      start_all()
      provider.wait_for_unit("canary.service")
      client.wait_for_unit("podman-web.service", timeout=180)
      inside = "podman exec web"

      with subtest("the container uses the tunnel and nothing else"):
          client.wait_until_succeeds(f"{inside} curl -sf --max-time 3 http://${tunnel.server4}:8080 | grep -q canary", timeout=60)
          client.succeed("curl -sf --max-time 3 http://${provider}:8080 | grep -q canary")
          client.fail(f"{inside} curl -s --interface eth1 --max-time 3 http://${provider}:8080")
          assert client.succeed(f"{inside} ls /sys/class/net").split() == ["lo", "wg0"]

      with subtest("the container does not learn the host's address"):
          hosts = client.succeed(f"{inside} cat /etc/hosts")
          assert "localhost" in hosts and "internal" not in hosts and "${client}" not in hosts, hosts

      with subtest("names resolve through the tunnel"):
          assert "nameserver ${tunnel.server4}" in client.succeed(f"{inside} cat /etc/resolv.conf")
          client.succeed(f"{inside} curl -sf --max-time 5 http://canary.test:8080 | grep -q canary")

      with subtest("a published port reaches the container"):
          client.wait_until_succeeds("curl -sf --max-time 3 http://localhost:8090 | grep -qx contained", timeout=30)

      with subtest("the container cannot change the firewall"):
          caps = client.succeed(f"{inside} grep CapEff /proc/1/status").split()[1]
          assert not int(caps, 16) & (1 << 12 | 1 << 13 | 1 << 21), caps

      with subtest("the doctor checks it, and it follows the tunnel"):
          client.wait_until_succeeds("vpn-confinement-doctor", timeout=60)
          report = doctor()
          assert report["services"]["podman-web"]["processAttached"], report
          assert report["services"]["podman-web"]["resolvConfBound"], report
          client.succeed("systemctl stop wireguard-wg0.service")
          client.fail("systemctl is-active podman-web.service")
          client.succeed("systemctl start wireguard-wg0.service podman-web.service")
          client.wait_until_succeeds(f"{inside} curl -sf --max-time 3 http://${tunnel.server4}:8080 | grep -q canary", timeout=60)
          report = doctor()
          assert report["services"]["podman-web"]["processAttached"], report
    '';
}
