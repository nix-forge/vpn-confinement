# Import together with inputs.vpn-confinement.nixosModules.default, and save
# your provider's WireGuard file at the path of configFile, readable by root only.
{ config, ... }: {
  services.vpnConfinement.namespaces.torrents = {
    wireguard = {
      interface = "wg-torrents";
      configFile = "/var/lib/vpn-confinement/torrents.conf";
    };
    # Open the Web UI at http://localhost:8080. Use an SSH tunnel for access
    # from another computer.
    publishToLocalhost.tcp = [ config.services.qbittorrent.webuiPort ];
  };

  services.qbittorrent = {
    enable = true;
    extraArgs = [ "--confirm-legal-notice" ];
  };
  systemd.services.qbittorrent.vpn.enable = true;
}
