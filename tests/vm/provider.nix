# A VPN provider on a machine of its own: a WireGuard server with one customer
# (key a), a name server and a canary service inside the tunnel. Tests that use
# wireguard.configFile hand the client what common.nix calls providerFile.
{ lib, pkgs, ... }:
let
  common = import ../common.nix;
  inherit (common) keys tunnel;
in
{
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
      serviceConfig.ExecStart = lib.getExe' (pkgs.callPackage ../tools/package.nix { }) "canary";
    };
  };
}
