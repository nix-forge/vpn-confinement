# Namespace lifecycle: the netns unit, endpoint pinning and WireGuard wiring.
{
  lib,
  config,
  pkgs,
  ...
}:
let
  inherit (lib)
    mapAttrs'
    mkDefault
    mkIf
    mkMerge
    nameValuePair
    optional
    optionalString
    ;
  cfg = config.services.vpnConfinement;
  vpnLib = import ./lib.nix { inherit lib; };
  rulesets = import ./nftables.nix { inherit lib pkgs; };
  namespaces = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;
  pinned = lib.filterAttrs (_: ns: ns.wireguard.endpointPinning.enable) namespaces;
  hostLinks = lib.filterAttrs (_: ns: ns.derived.hostLink.enable) namespaces;
  vethNames = lib.concatMap (ns: [
    ns.derived.hostLink.hostInterface
    ns.derived.hostLink.nsInterface
  ]) (lib.attrValues hostLinks);

  ip = "${pkgs.iproute2}/bin/ip";
  nft = "${pkgs.nftables}/bin/nft";
  netnsUnit = name: "vpn-confinement-netns@${name}.service";
  pinningUnit = name: "vpn-confinement-endpoint-pinning@${name}.service";
  wireguardUnit = ns: "wireguard-${ns.wireguard.interface}.service";
  bindTo = units: {
    after = units;
    bindsTo = units;
  };
  # A managed namespace that holds the WireGuard UDP socket, if any.
  managedSocketNamespace =
    ns:
    let
      socketNamespace = ns.wireguard.socketNamespace;
    in
    if socketNamespace != null && namespaces ? ${socketNamespace} then socketNamespace else null;

  helperHardening = {
    NoNewPrivileges = true;
    LockPersonality = true;
    RestrictSUIDSGID = true;
    SystemCallArchitectures = "native";
    AmbientCapabilities = [ ];
    Type = "oneshot";
    RemainAfterExit = true;
    RuntimeDirectoryMode = "0700";
  };

  netnsService =
    name: ns:
    let
      policy = rulesets.namespace name ns;
      link = ns.derived.hostLink;
      hostTable = vpnLib.hostLinkTableName name;
      removeHostLink = optionalString link.enable ''
        ${nft} delete table inet ${hostTable} 2>/dev/null || true
        ${ip} link del ${link.hostInterface} 2>/dev/null || true
      '';
      inNamespace = "${ip} netns exec ${name}";
    in
    {
      description = "Prepare VPN confinement namespace ${name}";
      partOf = [ (wireguardUnit ns) ];
      # Host nftables may flush the host-link table; start after it.
      after = optional link.enable "nftables.service";
      serviceConfig = helperHardening // {
        CapabilityBoundingSet = [
          "CAP_NET_ADMIN"
          "CAP_SYS_ADMIN"
        ];
        RuntimeDirectory = policy.runtimeDirectory;
      };
      # postStop (ExecStopPost) also runs after a failed start.
      script = ''
        set -eu
        # Never reuse a namespace left by a failed stop or another tool.
        ${pkgs.coreutils}/bin/mkdir -p /run/netns
        ${ip} netns del ${name} 2>/dev/null || true
        ${ip} netns add ${name}
        ${ip} -n ${name} link set lo up
        ${optionalString (ns.ipv6.mode == "disable") ''
          # Absent when the kernel booted with ipv6.disable=1.
          if [ -d /proc/sys/net/ipv6 ]; then
            ${inNamespace} ${pkgs.procps}/bin/sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
          fi
        ''}
        # The policy is loaded before any interface other than lo exists.
        ${inNamespace} ${nft} -f ${policy.file}
        ${optionalString link.enable ''
          ${nft} -f ${rulesets.hostLink name ns}
          ${ip} link del ${link.hostInterface} 2>/dev/null || true
          ${ip} link add ${link.hostInterface} type veth peer name ${link.nsInterface} netns ${name}
          ${ip} addr replace ${link.hostAddressIPv4}/30 dev ${link.hostInterface}
          ${ip} link set ${link.hostInterface} up
          ${ip} -n ${name} addr replace ${link.nsAddressIPv4}/30 dev ${link.nsInterface}
          ${ip} -n ${name} link set ${link.nsInterface} up
        ''}
        ${inNamespace} ${pkgs.runtimeShell} -c ${lib.escapeShellArg policy.capture}
      '';
      postStop = ''
        ${removeHostLink}
        ${ip} netns del ${name} 2>/dev/null || true
      '';
    };

  pinningService =
    name: ns:
    let
      policy = rulesets.endpoint name ns config.networking.wireguard.interfaces.${ns.wireguard.interface};
      source = managedSocketNamespace ns;
      socketNamespace = ns.wireguard.socketNamespace;
    in
    mkMerge [
      (bindTo (optional (source != null) (netnsUnit source)))
      {
        description = "Pin WireGuard endpoints of ${ns.wireguard.interface}";
        # A host nftables restart or flush removes this table; restart with it.
        after = [ "nftables.service" ];
        partOf = [
          (wireguardUnit ns)
          "nftables.service"
        ];
        serviceConfig =
          helperHardening
          // {
            PrivateTmp = true;
            ProtectSystem = "strict";
            ProtectHome = true;
            CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
            RuntimeDirectory = policy.runtimeDirectory;
          }
          // lib.optionalAttrs (socketNamespace != null && socketNamespace != "init") {
            NetworkNamespacePath = "/run/netns/${socketNamespace}";
          };
        script = ''
          set -eu
          ${nft} -f ${policy.file}
          ${policy.capture}
        '';
        postStop = "${nft} delete table inet ${policy.table} >/dev/null 2>&1 || true";
      }
    ];

  wireguardService =
    name: ns:
    bindTo (
      [ (netnsUnit name) ]
      ++ optional ns.wireguard.endpointPinning.enable (pinningUnit name)
      ++ optional (managedSocketNamespace ns != null) (netnsUnit (managedSocketNamespace ns))
    );

  wireguardInterface =
    name: ns:
    let
      inherit (ns.wireguard) peer;
    in
    mkMerge [
      {
        interfaceNamespace = mkDefault name;
        socketNamespace = mkIf (ns.wireguard.socketNamespace != null) (
          mkDefault ns.wireguard.socketNamespace
        );
        fwMark = mkIf ns.wireguard.endpointPinning.enable (
          mkDefault (toString ns.wireguard.endpointPinning.fwMark)
        );
      }
      (mkIf (peer != null) {
        # nixpkgs requires a refresh loop to keep a hostname endpoint current.
        dynamicEndpointRefreshSeconds = mkIf ((vpnLib.parseEndpoint peer.endpoint).family == "dns") (
          mkDefault 300
        );
        privateKeyFile = mkDefault ns.wireguard.privateKeyFile;
        ips = mkDefault ns.wireguard.addresses;
        mtu = mkDefault ns.wireguard.mtu;
        peers = mkDefault [
          {
            inherit (peer)
              publicKey
              endpoint
              presharedKeyFile
              persistentKeepalive
              ;
            allowedIPs = [ "0.0.0.0/0" ] ++ optional (ns.ipv6.mode == "tunnel") "::/0";
          }
        ];
      })
    ];
in
{
  config = mkIf cfg.enable {
    systemd.services = mkMerge [
      (mapAttrs' (
        name: ns: nameValuePair "vpn-confinement-netns@${name}" (netnsService name ns)
      ) namespaces)
      (mapAttrs' (
        name: ns: nameValuePair "vpn-confinement-endpoint-pinning@${name}" (pinningService name ns)
      ) pinned)
      (mapAttrs' (
        name: ns: nameValuePair "wireguard-${ns.wireguard.interface}" (wireguardService name ns)
      ) namespaces)
    ];
    networking.wireguard.interfaces = mapAttrs' (
      name: ns: nameValuePair ns.wireguard.interface (wireguardInterface name ns)
    ) namespaces;

    # These veths have module-owned static addresses. Host managers must not
    # add DHCP, IPv4LL or router-discovery configuration to them.
    networking.dhcpcd.denyInterfaces = vethNames;
    networking.networkmanager.unmanaged = map (name: "interface-name:${name}") vethNames;
    systemd.network.networks = lib.listToAttrs (
      map (name: {
        name = "09-vpn-confinement-${name}";
        value = {
          matchConfig.Name = name;
          linkConfig.Unmanaged = true;
        };
      }) vethNames
    );
  };
}
