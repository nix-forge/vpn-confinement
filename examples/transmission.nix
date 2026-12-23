# Import together with inputs.vpn-confinement.nixosModules.default.
# Replace the address, endpoint, public key and DNS with your provider's values.
{ config, lib, ... }:
let
  link = config.services.vpnConfinement.namespaces.downloads.derived.hostLink;
in
{
  services.vpnConfinement.namespaces.downloads = {
    dns.servers = [ "10.64.0.1" ];
    wireguard = {
      interface = "wg-downloads";
      privateKeyFile = "/var/lib/vpn-confinement/secrets/vpn-downloads.key";
      addresses = [ "10.0.0.2/32" ];
      peer = {
        # Documentation placeholder, not a usable provider configuration.
        publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
        endpoint = "192.0.2.1:51820";
      };
    };
    # The Web UI is reachable from the host at the derived veth address.
    publishToHost.tcp = [ 9091 ];
  };

  services.transmission = {
    enable = true;
    home = "/var/lib/transmission";
    openPeerPorts = false;
    openRPCPort = false;
    credentialsFile = "/var/lib/vpn-confinement/secrets/transmission-rpc.json";
    settings = {
      download-dir = "/var/lib/transmission/Downloads";
      incomplete-dir = "/var/lib/transmission/.incomplete";
      incomplete-dir-enabled = true;
      rpc-bind-address = link.nsAddressIPv4;
      rpc-authentication-required = true;
      rpc-whitelist-enabled = true;
      rpc-whitelist = link.hostAddressIPv4;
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

  # Install the two root-owned 0600 files here before the first activation.
  # These paths survive reboot. A secret manager may override them with /run paths.
  systemd.tmpfiles.rules = [
    "d /var/lib/vpn-confinement 0700 root root -"
    "d /var/lib/vpn-confinement/secrets 0700 root root -"
  ];

  # Keep the UI local. Use an SSH tunnel for access from another computer.
  services.nginx = {
    enable = true;
    virtualHosts.transmission = {
      listen = [
        {
          addr = "127.0.0.1";
          port = 9091;
        }
      ];
      locations."/" = {
        proxyPass = "http://${link.nsAddressIPv4}:9091";
        extraConfig = "proxy_set_header Host localhost;";
      };
    };
  };
}
