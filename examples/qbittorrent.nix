# Import together with inputs.vpn-confinement.nixosModules.default.
# Replace the address, endpoint, public key and DNS with your provider's values.
{ config, ... }:
let
  link = config.services.vpnConfinement.namespaces.torrents.derived.hostLink;
  # 8080 unless you set services.qbittorrent.webuiPort.
  inherit (config.services.qbittorrent) webuiPort;
in
{
  services.vpnConfinement.namespaces.torrents = {
    dns.servers = [ "10.64.0.1" ];
    wireguard = {
      interface = "wg-torrents";
      privateKeyFile = "/var/lib/vpn-confinement/secrets/vpn-torrents.key";
      addresses = [ "10.0.0.2/32" ];
      peer = {
        # Documentation placeholder, not a usable provider configuration.
        publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
        endpoint = "192.0.2.1:51820";
      };
    };
    # The Web UI is reachable from the host at the derived veth address.
    publishToHost.tcp = [ webuiPort ];
  };

  services.qbittorrent = {
    enable = true;
    extraArgs = [ "--confirm-legal-notice" ];
  };
  systemd.services.qbittorrent.vpn.enable = true;

  # Keep the UI local. Use an SSH tunnel for access from another computer.
  services.nginx = {
    enable = true;
    virtualHosts.qbittorrent = {
      listen = [
        {
          addr = "127.0.0.1";
          port = webuiPort;
        }
      ];
      locations."/" = {
        proxyPass = "http://${link.nsAddressIPv4}:${toString webuiPort}";
        # qBittorrent rejects logins unless Host matches the browser's address,
        # port included. Reach it on this port, also through an SSH tunnel.
        extraConfig = "proxy_set_header Host $host:$server_port;";
      };
    };
  };
}
