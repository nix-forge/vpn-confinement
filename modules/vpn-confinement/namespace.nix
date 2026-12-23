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
  addresses = import ./addresses.nix { inherit lib; };
  names = import ./names.nix { inherit lib; };
  rulesets = import ./nftables.nix { inherit lib pkgs; };
  namespaces = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;
  # The others get their tunnel from config-file.nix.
  declared = lib.filterAttrs (_: ns: ns.wireguard.configFile == null) namespaces;
  pinned = lib.filterAttrs (_: ns: ns.wireguard.endpointPinning.enable) namespaces;
  hostLinks = lib.filterAttrs (_: ns: ns.derived.hostLink.enable) namespaces;
  vethNames = lib.concatMap (ns: [
    ns.derived.hostLink.hostInterface
    ns.derived.hostLink.nsInterface
  ]) (lib.attrValues hostLinks);

  ip = lib.getExe' pkgs.iproute2 "ip";
  nft = lib.getExe pkgs.nftables;
  mkdir = lib.getExe' pkgs.coreutils "mkdir";
  rm = lib.getExe' pkgs.coreutils "rm";
  sysctl = lib.getExe' pkgs.procps "sysctl";
  netnsUnit = name: "${names.netnsUnit name}.service";
  pinningUnit = name: "${names.endpointPinningUnit name}.service";
  wireguardUnit = ns: "${names.wireguardUnit ns}.service";
  bindTo = units: {
    after = units;
    bindsTo = units;
  };
  # The unit of the namespace that holds the WireGuard UDP socket, if this
  # module manages it.
  socketNetnsUnits =
    ns:
    let
      socketNamespace = names.socketNamespace ns;
    in
    optional (socketNamespace != null && namespaces ? ${socketNamespace}) (netnsUnit socketNamespace);

  helperHardening = {
    NoNewPrivileges = true;
    LockPersonality = true;
    RestrictSUIDSGID = true;
    SystemCallArchitectures = "native";
    AmbientCapabilities = [ ];
    Type = "oneshot";
    RemainAfterExit = true;
  };

  # nixpkgs starts peers after network-online.target, for endpoints that are
  # host names. An address needs no network: the peer, and with it every
  # confined service, would only wait longer at boot.
  peerUnits = lib.mkMerge (
    lib.mapAttrsToList (
      _: ns:
      lib.genAttrs'
        (builtins.filter (unit: lib.hasInfix "-peer-" unit && !lib.hasSuffix "-refresh.service" unit) (
          config.systemd.targets.${names.wireguardUnit ns}.wants or [ ]
        ))
        (
          unit:
          nameValuePair (lib.removeSuffix ".service" unit) { after = lib.mkForce [ (wireguardUnit ns) ]; }
        )
    ) declared
  );

  netnsService =
    name: ns:
    let
      policy = rulesets.namespace name ns;
      link = ns.derived.hostLink;
      hostLinkTable = rulesets.hostLink name ns;
      removeHostLink = optionalString link.enable ''
        ${nft} delete table inet ${hostLinkTable.name} 2>/dev/null || true
        ${ip} link del ${link.hostInterface} 2>/dev/null || true
      '';
      inNamespace = "${ip} netns exec ${name}";
      loadPolicy = "${inNamespace} ${nft} -f /etc/${names.policyFile name}";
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
        # The services stop with the namespace, so none of them has an old
        # forwarded port. Otherwise they would restart while they start, and some
        # programs then hang. "+": the files belong to another user. Also without
        # portForwarding, because a changed command restarts the tunnel.
        ExecStopPost = [
          "+${rm} -f ${lib.concatStringsSep " " (lib.attrValues (names.portForwardingOutputs name))}"
        ];
      };
      reloadTriggers = [ policy.file ];
      # Open connections meet the new rules with their next packet.
      reload = loadPolicy;
      # postStop (ExecStopPost) also runs after a failed start.
      script = ''
        set -eu
        # Never reuse a namespace left by a failed stop or another tool.
        ${mkdir} -p /run/netns
        ${ip} netns del ${name} 2>/dev/null || true
        ${ip} netns add ${name}
        ${ip} -n ${name} link set lo up
        ${optionalString (ns.ipv6.mode == "disable") ''
          # Absent when the kernel booted with ipv6.disable=1.
          if [ -d /proc/sys/net/ipv6 ]; then
            ${inNamespace} ${sysctl} -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
          fi
        ''}
        # The policy is loaded before any interface other than lo exists.
        ${loadPolicy}
        # The host lets every group send pings; a new namespace lets none.
        # Containers may refuse the write, and only ping depends on it.
        ${inNamespace} ${sysctl} -q -w net.ipv4.ping_group_range="$(${sysctl} -n net.ipv4.ping_group_range)" || true
        ${optionalString link.enable ''
          ${nft} -f ${hostLinkTable.file}
          ${ip} link del ${link.hostInterface} 2>/dev/null || true
          ${ip} link add ${link.hostInterface} type veth peer name ${link.nsInterface} netns ${name}
          ${ip} addr replace ${link.hostAddressIPv4}/30 dev ${link.hostInterface}
          ${ip} link set ${link.hostInterface} up
          ${ip} -n ${name} addr replace ${link.nsAddressIPv4}/30 dev ${link.nsInterface}
          ${ip} -n ${name} link set ${link.nsInterface} up
        ''}
      '';
      postStop = ''
        ${removeHostLink}
        ${ip} netns del ${name} 2>/dev/null || true
      '';
    };

  pinningService =
    name: ns:
    let
      policy = rulesets.endpointPinning name ns (
        config.networking.wireguard.interfaces.${ns.wireguard.interface} or { }
      );
      socketNamespace = names.socketNamespace ns;
    in
    mkMerge [
      (bindTo (socketNetnsUnits ns))
      {
        description = "Pin WireGuard endpoints of ${ns.wireguard.interface}";
        # Load after host nftables. Not partOf it: a restart there would
        # restart the tunnel and every confined service.
        after = [ "nftables.service" ];
        partOf = [ (wireguardUnit ns) ];
        serviceConfig =
          helperHardening
          // {
            PrivateTmp = true;
            ProtectSystem = "strict";
            ProtectHome = true;
            CapabilityBoundingSet = [ "CAP_NET_ADMIN" ];
          }
          // lib.optionalAttrs (socketNamespace != null) {
            NetworkNamespacePath = names.netnsPath socketNamespace;
          };
        script = ''
          set -eu
          ${nft} -f ${policy.file}
        '';
        postStop = "${nft} delete table inet ${policy.name} >/dev/null 2>&1 || true";
      }
    ];

  wireguardService =
    name: ns:
    bindTo (
      [ (netnsUnit name) ]
      ++ optional ns.wireguard.endpointPinning.enable (pinningUnit name)
      ++ socketNetnsUnits ns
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
        dynamicEndpointRefreshSeconds = mkIf ((addresses.parseEndpoint peer.endpoint).family == "dns") (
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
      (mapAttrs' (name: ns: nameValuePair (names.netnsUnit name) (netnsService name ns)) namespaces)
      (mapAttrs' (
        name: ns: nameValuePair (names.endpointPinningUnit name) (pinningService name ns)
      ) pinned)
      (mapAttrs' (name: ns: nameValuePair (names.wireguardUnit ns) (wireguardService name ns)) namespaces)
      peerUnits
    ];
    environment.etc = mapAttrs' (
      name: ns: nameValuePair (names.policyFile name) { source = (rulesets.namespace name ns).file; }
    ) namespaces;
    networking.wireguard.interfaces = mapAttrs' (
      name: ns: nameValuePair ns.wireguard.interface (wireguardInterface name ns)
    ) declared;

    # These veths have module-owned static addresses. Host managers must not
    # add DHCP, IPv4LL or router-discovery configuration to them.
    networking.dhcpcd.denyInterfaces = vethNames;
    networking.networkmanager.unmanaged = map (name: "interface-name:${name}") vethNames;
    systemd.network.networks = lib.genAttrs' vethNames (
      name:
      nameValuePair "09-vpn-confinement-${name}" {
        matchConfig.Name = name;
        linkConfig.Unmanaged = true;
      }
    );
  };
}
