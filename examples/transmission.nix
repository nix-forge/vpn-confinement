# Import together with inputs.vpn-confinement.nixosModules.default, and save
# your provider's WireGuard file at the path of configFile, readable by root only.
{ config, lib, ... }: {
  services.vpnConfinement.namespaces.downloads = {
    wireguard = {
      interface = "wg-downloads";
      configFile = "/var/lib/vpn-confinement/downloads.conf";
    };
    # Open the Web UI at http://localhost:9091. Use an SSH tunnel for access
    # from another computer.
    publishToLocalhost.tcp = [ 9091 ];
  };

  services.transmission = {
    enable = true;
    home = "/var/lib/transmission";
    openPeerPorts = false;
    openRPCPort = false;
    credentialsFile = "/var/lib/vpn-confinement/transmission-rpc.json";
    settings = {
      download-dir = "/var/lib/transmission/Downloads";
      incomplete-dir = "/var/lib/transmission/.incomplete";
      incomplete-dir-enabled = true;
      # Only the namespace itself can connect; publishToLocalhost does so for
      # programs on the host.
      rpc-bind-address = "127.0.0.1";
      rpc-authentication-required = true;
      rpc-whitelist-enabled = true;
      rpc-whitelist = "127.0.0.1";
      rpc-host-whitelist-enabled = true;
      rpc-host-whitelist = "localhost,127.0.0.1";
      port-forwarding-enabled = false;
      peer-port-random-on-start = false;
      peer-port = 51413;
    };
  };
  systemd.services.transmission = {
    vpn = {
      enable = true;
      hardeningProfile = "strict";
      # nixpkgs runs a root (+) ExecStartPre that prepares the state directory.
      allowPrivilegedCommands = true;
    };
    # nixpkgs also binds the host's /run, which would replace the private
    # /run that keeps nscd, the system bus and other host sockets out of
    # reach. Bind only the directories the daemon writes.
    # The list repeats nixpkgs' own, without "/run".
    serviceConfig.BindPaths = lib.mkForce (
      with config.services.transmission;
      [
        "${home}/.config/transmission-daemon"
        settings.download-dir
      ]
      ++ lib.optional settings.incomplete-dir-enabled settings.incomplete-dir
      ++ lib.optional (
        settings.watch-dir-enabled && settings.trash-original-torrent-files
      ) settings.watch-dir
    );
  };
}
