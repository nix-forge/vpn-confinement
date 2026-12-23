# A WireGuard server in the host namespace of the same VM, reached over
# loopback, with a resolver and canary services at its tunnel address.
# Clients: namespace keys a (10.100.0.2) and b (10.100.0.3).
{ lib, pkgs, ... }:
let
  common = import ../common.nix;
  inherit (common) keys tunnel;
  tools = pkgs.callPackage ../tools/package.nix { };
  keyFile = name: {
    "wg-test/${name}.key" = {
      text = keys.${name}.private;
      mode = "0400";
    };
  };
in
{
  environment.etc = keyFile "a" // keyFile "b" // keyFile "server";
  # The resolver and canary listen on the server's tunnel address.
  networking.firewall.trustedInterfaces = [ "wg-peer" ];

  networking.wireguard.interfaces.wg-peer = {
    ips = [ "${tunnel.server4}/24" ];
    listenPort = common.wireguardPort;
    privateKeyFile = "/etc/wg-test/server.key";
    peers = [
      {
        publicKey = keys.a.public;
        allowedIPs = [ "${tunnel.a4}/32" ];
      }
      {
        publicKey = keys.b.public;
        allowedIPs = [ "${tunnel.b4}/32" ];
      }
    ];
  };

  systemd.services =
    lib.mapAttrs
      (_: command: {
        wantedBy = [ "multi-user.target" ];
        after = [ "wireguard-wg-peer.service" ];
        bindsTo = [ "wireguard-wg-peer.service" ];
        serviceConfig.ExecStart = command;
      })
      {
        tunnel-resolver = lib.concatStringsSep " " [
          "${lib.getExe pkgs.dnsmasq} --keep-in-foreground --pid-file= --no-resolv --no-hosts"
          "--bind-interfaces --listen-address=${tunnel.server4} --address=/test/${tunnel.server4}"
          "--log-queries --log-facility=-"
        ];
        tunnel-canary = lib.getExe' tools "canary";
      };
}
