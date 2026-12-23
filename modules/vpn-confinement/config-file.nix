# wireguard.configFile: the tunnel comes from the provider's own file.
#
# The file is read at run time, so its keys never enter the Nix store. The
# config unit parses it without privileges, a network or the file's path, and
# writes the few files that the units after it load: the firewall includes
# dns.nft and endpoints.nft (nftables.nix), and services see resolv.conf.
# From there on the units have the names that nixpkgs gives its own tunnels,
# so nothing else in the module depends on where a tunnel comes from.
{
  lib,
  config,
  pkgs,
  ...
}:
let
  inherit (lib)
    getExe
    getExe'
    mapAttrs'
    nameValuePair
    ;
  cfg = config.services.vpnConfinement;
  vpnLib = import ./lib.nix { inherit lib; };
  rulesets = import ./nftables.nix { inherit lib pkgs; };
  namespaces = lib.filterAttrs (_: ns: ns.enable && ns.wireguard.configFile != null) cfg.namespaces;

  tool = getExe (pkgs.callPackage ../../packages/tunnel/package.nix { });
  ip = getExe' pkgs.iproute2 "ip";
  nft = getExe pkgs.nftables;
  wg = getExe pkgs.wireguard-tools;

  configUnit = name: "vpn-confinement-config@${name}";
  # Command prefix that runs in the namespace of the encrypted traffic.
  outside =
    ns:
    let
      inherit (ns.wireguard) socketNamespace;
    in
    lib.optionals (socketNamespace != null && socketNamespace != "init") [
      ip
      "netns"
      "exec"
      socketNamespace
    ];
  inside = name: [
    ip
    "netns"
    "exec"
    name
  ];

  settings =
    name: ns:
    let
      pinning = ns.wireguard.endpointPinning;
      pin = rulesets.endpoint name ns { };
    in
    pkgs.writers.writeJSON "vpn-confinement-${name}-tunnel.json" {
      inherit (ns.wireguard) interface;
      inherit (pinning) fwMark;
      ipv6 = ns.ipv6.mode == "tunnel";
      dns = ns.dns.servers;
      inherit (ns.dns) search;
      directory = vpnLib.configDirectory name;
      pinTable = pin.table;
      pin = lib.optionals pinning.enable (
        outside ns
        ++ [
          nft
          "-f"
          "${pin.file}"
        ]
      );
      wg = inside name ++ [ wg ];
    };

  # Parses untrusted text, so it gets nothing but that text.
  configService = name: ns: {
    description = "Read the WireGuard file of VPN confinement namespace ${name}";
    # Restarting the tunnel reads the file again.
    partOf = [ "wireguard-${ns.wireguard.interface}.service" ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${tool} render ${settings name ns}";
      LoadCredential = "config:${ns.wireguard.configFile}";
      RuntimeDirectory = "vpn-confinement/${name}";
      CapabilityBoundingSet = "";
      NoNewPrivileges = true;
      PrivateNetwork = true;
      PrivateDevices = true;
      PrivateTmp = true;
      PrivateIPC = true;
      ProtectSystem = "strict";
      ProtectHome = true;
      ProtectClock = true;
      ProtectControlGroups = true;
      ProtectHostname = true;
      ProtectKernelLogs = true;
      ProtectKernelModules = true;
      ProtectKernelTunables = true;
      ProtectProc = "invisible";
      RestrictAddressFamilies = "none";
      RestrictNamespaces = true;
      RestrictRealtime = true;
      RestrictSUIDSGID = true;
      LockPersonality = true;
      MemoryDenyWriteExecute = true;
      SystemCallArchitectures = "native";
      SystemCallFilter = [
        "@system-service"
        "~@privileged"
      ];
    };
  };

  wireguardService =
    name: ns:
    let
      inherit (ns.wireguard) interface;
      directory = vpnLib.configDirectory name;
      run = lib.concatStringsSep " ";
    in
    {
      description = "WireGuard tunnel ${interface} of VPN confinement namespace ${name}";
      wantedBy = [ "multi-user.target" ];
      # No network-online.target: without a network the tunnel waits, and its
      # services with it, but nothing fails.
      after = [ "network-pre.target" ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        NoNewPrivileges = true;
        CapabilityBoundingSet = [
          "CAP_NET_ADMIN"
          "CAP_SYS_ADMIN"
        ];
      };
      script = ''
        set -eu
        # Created outside, so the encrypted traffic keeps leaving from there.
        ${run (outside ns ++ [ ip ])} link add ${interface} type wireguard
        ${run (outside ns ++ [ ip ])} link set ${interface} netns ${name}
        ${run (inside name)} ${wg} setconf ${interface} ${directory}/wireguard.conf
        ${ip} -n ${name} -batch ${directory}/interface.batch
      '';
      # The interface is left outside if the move failed.
      postStop = ''
        ${ip} -n ${name} link del ${interface} 2>/dev/null \
          || ${run (outside ns ++ [ ip ])} link del ${interface} 2>/dev/null || true
      '';
    };

  # Looks up endpoints that are host names, again whenever one stops
  # answering. Skipped when the file has only addresses.
  endpointService =
    name: ns:
    let
      wireguard = "wireguard-${ns.wireguard.interface}.service";
    in
    {
      description = "Resolve the WireGuard endpoints of VPN confinement namespace ${name}";
      wantedBy = [ wireguard ];
      bindsTo = [ wireguard ];
      after = [ wireguard ];
      unitConfig = {
        ConditionPathExists = "${vpnLib.configDirectory name}/endpoints.json";
        StartLimitIntervalSec = 0;
      };
      serviceConfig = {
        Type = "exec";
        ExecStart = "${tool} resolve ${settings name ns}";
        Restart = "always";
        RestartSec = 5;
        ReadWritePaths = [ (vpnLib.configDirectory name) ];
        CapabilityBoundingSet = [
          "CAP_NET_ADMIN"
          "CAP_SYS_ADMIN"
        ];
        NoNewPrivileges = true;
        PrivateTmp = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        LockPersonality = true;
        MemoryDenyWriteExecute = true;
        SystemCallArchitectures = "native";
      };
    };
in
{
  config = lib.mkIf (cfg.enable && namespaces != { }) {
    # As networking.wireguard does for its interfaces.
    boot.kernelModules = [ "wireguard" ];
    environment.systemPackages = [ pkgs.wireguard-tools ];
    systemd.services = lib.mkMerge [
      (mapAttrs' (name: ns: nameValuePair (configUnit name) (configService name ns)) namespaces)
      (mapAttrs' (
        name: ns: nameValuePair "wireguard-${ns.wireguard.interface}" (wireguardService name ns)
      ) namespaces)
      (mapAttrs' (
        name: ns: nameValuePair "vpn-confinement-endpoints@${name}" (endpointService name ns)
      ) namespaces)
      # The firewall includes what this unit writes.
      (mapAttrs' (
        name: _:
        nameValuePair "vpn-confinement-netns@${name}" {
          after = [ "${configUnit name}.service" ];
          bindsTo = [ "${configUnit name}.service" ];
        }
      ) namespaces)
      (mapAttrs' (
        name: _:
        nameValuePair "vpn-confinement-endpoint-pinning@${name}" {
          after = [ "${configUnit name}.service" ];
          bindsTo = [ "${configUnit name}.service" ];
        }
      ) (lib.filterAttrs (_: ns: ns.wireguard.endpointPinning.enable) namespaces))
    ];
  };
}
