# wireguard.configFile: the tunnel comes from the provider's own file.
#
# The file is read at run time, so its keys never enter the Nix store. The
# config-file unit parses it without capabilities, a network or the file's path,
# and writes the few files that the units after it load (configFileOutputs in
# names.nix).
# The service and the target have the names and the meaning that nixpkgs gives
# those of its own tunnels, so units.nix, proxies.nix and run.nix attach to
# either kind the same way.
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
  names = import ./names.nix { inherit lib; };
  rulesets = import ./nftables.nix { inherit lib pkgs; };
  namespaces = lib.filterAttrs (_: ns: ns.enable && ns.wireguard.configFile != null) cfg.namespaces;

  tool = getExe (pkgs.callPackage ../../packages/config-file/package.nix { });
  ip = getExe' pkgs.iproute2 "ip";
  nft = getExe pkgs.nftables;
  wg = getExe pkgs.wireguard-tools;

  configFileUnit = name: "${names.configFileUnit name}.service";
  wireguardUnit = ns: "${names.wireguardUnit ns}.service";

  # Command prefixes: in the confinement namespace, and in the one that sends
  # the encrypted traffic.
  inside = name: [
    ip
    "netns"
    "exec"
    name
  ];
  outside =
    ns:
    let
      socketNamespace = names.socketNamespace ns;
    in
    lib.optionals (socketNamespace != null) (inside socketNamespace);

  settings =
    name: ns:
    let
      pinning = rulesets.endpointPinning name ns { };
    in
    pkgs.writers.writeJSON "vpn-confinement-${name}-config-file.json" {
      inherit (ns.wireguard) interface;
      inherit (ns.wireguard.endpointPinning) fwMark;
      ipv6 = ns.ipv6.mode == "tunnel";
      dnsServers = ns.dns.servers;
      dnsSearch = ns.dns.search;
      outputs = names.configFileOutputs name;
      inherit (names) namespaceTable;
      pinningTable = pinning.name;
      loadPinning = lib.optionals ns.wireguard.endpointPinning.enable (
        outside ns
        ++ [
          nft
          "-f"
          pinning.file
        ]
      );
      wg = inside name ++ [ wg ];
    };

  # Parses untrusted text, so it gets nothing but that text.
  configFileService = name: ns: {
    description = "Read the provider file of VPN confinement namespace ${name}";
    # Restarting the tunnel reads the file again.
    partOf = [ (wireguardUnit ns) ];
    serviceConfig = {
      Type = "oneshot";
      RemainAfterExit = true;
      ExecStart = "${tool} render ${settings name ns}";
      LoadCredential = "config:${ns.wireguard.configFile}";
      RuntimeDirectory = names.configFileRuntimeDirectory name;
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
      outputs = names.configFileOutputs name;
      run = lib.concatStringsSep " ";
    in
    {
      description = "WireGuard tunnel ${interface} of VPN confinement namespace ${name}";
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
        ${run (inside name)} ${wg} setconf ${interface} ${outputs.wireguard}
        ${ip} -n ${name} -batch ${outputs.interface}
      '';
      # The interface is left outside if the move failed.
      postStop = ''
        ${ip} -n ${name} link del ${interface} 2>/dev/null \
          || ${run (outside ns ++ [ ip ])} link del ${interface} 2>/dev/null || true
      '';
    };

  # The service above also sets the peers and routes, so nothing else is wanted.
  wireguardTarget = name: ns: {
    description = "WireGuard tunnel ${ns.wireguard.interface} of VPN confinement namespace ${name} with its peers";
    wantedBy = [ "multi-user.target" ];
    wants = [ (wireguardUnit ns) ];
    after = [ (wireguardUnit ns) ];
  };

  # Looks up endpoints that are host names, again whenever one stops
  # answering. Skipped when the file has only addresses.
  endpointResolverService = name: ns: {
    description = "Resolve the WireGuard endpoints of VPN confinement namespace ${name}";
    wantedBy = [ (wireguardUnit ns) ];
    bindsTo = [ (wireguardUnit ns) ];
    after = [ (wireguardUnit ns) ];
    unitConfig = {
      ConditionPathExists = (names.configFileOutputs name).endpoints;
      StartLimitIntervalSec = 0;
    };
    serviceConfig = {
      Type = "exec";
      ExecStart = "${tool} resolve ${settings name ns}";
      Restart = "always";
      RestartSec = 5;
      ReadWritePaths = [ (names.configFileDirectory name) ];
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

  # The firewall and the pinning table include what the config-file unit writes.
  afterConfigFile = name: {
    after = [ (configFileUnit name) ];
    bindsTo = [ (configFileUnit name) ];
  };
in
{
  config = lib.mkIf (cfg.enable && namespaces != { }) {
    # As networking.wireguard does for its interfaces.
    boot.kernelModules = [ "wireguard" ];
    environment.systemPackages = [ pkgs.wireguard-tools ];
    systemd.targets = mapAttrs' (
      name: ns: nameValuePair (names.wireguardUnit ns) (wireguardTarget name ns)
    ) namespaces;
    systemd.services = lib.mkMerge [
      (mapAttrs' (
        name: ns: nameValuePair (names.configFileUnit name) (configFileService name ns)
      ) namespaces)
      (mapAttrs' (name: ns: nameValuePair (names.wireguardUnit ns) (wireguardService name ns)) namespaces)
      (mapAttrs' (
        name: ns: nameValuePair (names.endpointResolverUnit name) (endpointResolverService name ns)
      ) namespaces)
      (mapAttrs' (name: _: nameValuePair (names.netnsUnit name) (afterConfigFile name)) namespaces)
      (mapAttrs' (name: _: nameValuePair (names.endpointPinningUnit name) (afterConfigFile name)) (
        lib.filterAttrs (_: ns: ns.wireguard.endpointPinning.enable) namespaces
      ))
    ];
  };
}
