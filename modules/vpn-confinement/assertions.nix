# Cross-option checks. Format checks live in the option types (types.nix).
{ lib, config, ... }:
let
  inherit (lib)
    all
    any
    concatMap
    concatStringsSep
    filterAttrs
    mapAttrsToList
    optional
    optionals
    ;
  cfg = config.services.vpnConfinement;
  vpnLib = import ./lib.nix { inherit lib; };
  audit = import ./service-audit.nix { inherit lib; };
  services = config.systemd.services;
  sockets = config.systemd.sockets;
  wireguardInterfaces = config.networking.wireguard.interfaces;
  namespaces = filterAttrs (_: ns: ns.enable) cfg.namespaces;
  confined = filterAttrs (_: unit: unit.vpn.enable);
  path = name: "/run/netns/${name}";
  check = assertion: message: { inherit assertion message; };
  # Families that bypass the namespace firewall or reach host-wide kernel state.
  riskyFamilies = [
    "AF_BLUETOOTH"
    "AF_NETLINK"
    "AF_PACKET"
    "AF_VSOCK"
  ];
  hostnameEndpoint =
    peer:
    let
      endpoint = peer.endpoint or null;
    in
    endpoint != null && (vpnLib.parseEndpoint endpoint).family or null == "dns";
  duplicates =
    values: lib.unique (builtins.filter (value: lib.count (other: other == value) values > 1) values);
  unique =
    what: values:
    check (duplicates values == [ ])
      "${what} must be unique across enabled namespaces; duplicated: ${concatStringsSep ", " (map toString (duplicates values))}.";

  namespaceChecks =
    name: ns:
    let
      p = "services.vpnConfinement.namespaces.${name}";
      wg = ns.wireguard.interface;
      w = "networking.wireguard.interfaces.${wg}";
      wgConfig = wireguardInterfaces.${wg};
      peers = wgConfig.peers or [ ];
      highAssurance = ns.securityProfile == "highAssurance";
      endpoints = builtins.filter (endpoint: endpoint != null) (map (peer: peer.endpoint or null) peers);
      parsed = map vpnLib.parseEndpoint endpoints;
      refreshes =
        peer:
        (
          if peer.dynamicEndpointRefreshSeconds or null != null then
            peer.dynamicEndpointRefreshSeconds
          else
            wgConfig.dynamicEndpointRefreshSeconds or 0
        ) > 0;
      inlineSecrets =
        (wgConfig.privateKey or null) != null || any (peer: (peer.presharedKey or null) != null) peers;
      keyPaths = builtins.filter (key: key != null) (
        [ (wgConfig.privateKeyFile or null) ] ++ map (peer: peer.presharedKeyFile or null) peers
      );
      # Only a defined interface makes the WireGuard checks meaningful. Without
      # one, a single message replaces their cascade.
      usable =
        peers != [ ]
        && ((wgConfig.privateKeyFile or null) != null || (wgConfig.privateKey or null) != null);
      routes = (wgConfig.ips or [ ]) ++ concatMap (peer: peer.allowedIPs or [ ]) peers;
    in
    [
      (check (ns.dns.servers != [ ]) "${p}.dns.servers must be non-empty.")
      (check (
        ns.ipv6.mode == "tunnel" || (vpnLib.splitFamilies ns.dns.servers).ipv6 == [ ]
      ) "${p}.dns.servers cannot include IPv6 when ipv6.mode = \"disable\".")
      (check (
        ns.ipv6.mode == "tunnel" || (vpnLib.splitFamilies ns.egress.allowedCidrs).ipv6 == [ ]
      ) "${p}.egress.allowedCidrs cannot include IPv6 CIDRs when ipv6.mode = \"disable\".")
      (check (ns.wireguard.socketNamespace != name)
        "${p}.wireguard.socketNamespace must not be the confinement namespace itself; use null or \"init\"."
      )
      (check (
        ns.wireguard.peer == null || (ns.wireguard.privateKeyFile != null && ns.wireguard.addresses != [ ])
      ) "${p}.wireguard.peer requires wireguard.privateKeyFile and wireguard.addresses.")
      (check usable "${p}.wireguard.interface = \"${wg}\", but ${w} has no peers or private key. Set ${p}.wireguard.{privateKeyFile, addresses, peer}, define ${w} (see examples/transmission.nix), or point wireguard.interface at the interface you defined.")
    ]
    ++ optionals highAssurance [
      (check (
        !ns.wireguard.allowInsecureKeyMaterial
      ) "${p}.securityProfile = \"highAssurance\" rejects wireguard.allowInsecureKeyMaterial.")
      (check (
        ns.dns.mode == "strict"
      ) "${p}.securityProfile = \"highAssurance\" requires dns.mode = \"strict\".")
      (check (!ns.dns.allowHostResolverIPC)
        "${p}.securityProfile = \"highAssurance\" rejects dns.allowHostResolverIPC = true because host resolver IPC resolves names outside the tunnel."
      )
      (check (
        ns.egress.mode == "allowList"
      ) "${p}.securityProfile = \"highAssurance\" requires egress.mode = \"allowList\".")
      (check (ns.egress.allowedCidrs != [ ])
        "${p}.securityProfile = \"highAssurance\" requires egress.allowedCidrs to be non-empty so egress remains destination-constrained."
      )
      (check (!ns.wireguard.allowHostnameEndpoints)
        "${p}.securityProfile = \"highAssurance\" rejects wireguard.allowHostnameEndpoints = true; use literal peer endpoint IPs instead."
      )
    ]
    ++ optionals usable (
      [
        (check (!inlineSecrets || (ns.wireguard.allowInsecureKeyMaterial && !highAssurance)) (
          "${p} rejects inline WireGuard secrets (${w}.privateKey or peers.*.presharedKey) because they land in the Nix store. Use privateKeyFile and presharedKeyFile"
          + (if highAssurance then "." else ", or set wireguard.allowInsecureKeyMaterial = true.")
        ))
        (check (
          ns.wireguard.allowInsecureKeyMaterial
          || all (
            key: !(lib.hasPrefix builtins.storeDir (toString key)) && !(builtins.hasContext (toString key))
          ) keyPaths
        ) "${p} rejects Nix-store WireGuard key files. Use string paths to secrets outside the store.")
        (check (
          (wgConfig.interfaceNamespace or null) == name
        ) "services.vpnConfinement owns ${w}.interfaceNamespace; set it to ${name} (or leave unset).")
        (check ((wgConfig.socketNamespace or null) == ns.wireguard.socketNamespace)
          "services.vpnConfinement owns ${w}.socketNamespace; set ${p}.wireguard.socketNamespace instead (or leave it unset)."
        )
        (check (all (endpoint: endpoint != null) parsed)
          "${p} requires ${w}.peers.*.endpoint to use a valid WireGuard endpoint syntax (IPv4:port, [IPv6]:port, or hostname:port)."
        )
        (check (ns.wireguard.allowHostnameEndpoints || !any hostnameEndpoint peers)
          "${p} defaults to literal WireGuard peer endpoint IPs. Set wireguard.allowHostnameEndpoints = true to opt into hostname:port endpoints."
        )
        (check (all (peer: !hostnameEndpoint peer || refreshes peer) peers)
          "${p} allows hostname WireGuard endpoints only when effective dynamic endpoint refresh is enabled on ${w} (interface-level or per-peer dynamicEndpointRefreshSeconds > 0)."
        )
        (check (!highAssurance || (wgConfig.allowedIPsAsRoutes or true))
          "${p}.securityProfile = \"highAssurance\" requires ${w}.allowedIPsAsRoutes = true so peer routes remain installed inside the namespace."
        )
        (check (
          ns.ipv6.mode != "tunnel" || any (route: vpnLib.isIpv6 (lib.head (lib.splitString "/" route))) routes
        ) "${p}.ipv6.mode = \"tunnel\" requires IPv6 routes on ${w}.")
      ]
      ++ optionals ns.wireguard.endpointPinning.enable [
        (check (endpoints != [ ] && all (endpoint: vpnLib.isLiteralEndpoint endpoint) endpoints)
          "${p}.wireguard.endpointPinning.enable requires every peer in ${w} to have a literal IP endpoint. Set endpointPinning.enable = false for peers without an endpoint."
        )
        (check ((wgConfig.fwMark or null) == toString ns.wireguard.endpointPinning.fwMark)
          "${p}.wireguard.endpointPinning.enable requires ${w}.fwMark to match wireguard.endpointPinning.fwMark (${toString ns.wireguard.endpointPinning.fwMark}); leave the WireGuard fwMark unset or set the pinning mark to it."
        )
      ]
    );

  namespaceWarnings =
    name: ns:
    let
      p = "services.vpnConfinement.namespaces.${name}";
      wg = ns.wireguard.interface;
      w = "networking.wireguard.interfaces.${wg}";
      wgConfig = wireguardInterfaces.${wg};
      peers = wgConfig.peers or [ ];
      balanced = ns.securityProfile != "highAssurance";
      socketNamespace = ns.wireguard.socketNamespace;
    in
    optional (any hostnameEndpoint peers) "${p} uses hostname WireGuard peer endpoints on ${wg}. nixpkgs resolves them inside the confinement namespace, which works only through the host's nscd, so the host resolver sees the provider hostname. Literal IP endpoints avoid this."
    ++ optional ns.dns.allowHostResolverIPC "${p}.dns.allowHostResolverIPC = true: confined services resolve names through host nscd, systemd-resolved or D-Bus, so lookups leave outside the tunnel."
    ++
      optional (balanced && (wgConfig.privateKey or null) != null)
        "${p} uses ${w}.privateKey. Inline WireGuard secrets land in the Nix store; prefer privateKeyFile or generatePrivateKeyFile."
    ++
      optional (balanced && any (peer: (peer.presharedKey or null) != null) peers)
        "${p} uses an inline ${w}.peers.*.presharedKey. Inline WireGuard secrets land in the Nix store; prefer presharedKeyFile."
    ++
      optional (balanced && !(wgConfig.allowedIPsAsRoutes or true))
        "${p} uses ${w}.allowedIPsAsRoutes = false. vpn-confinement expects WireGuard allowedIPs routes to exist inside the namespace; disabling them is advanced and can break reachability or fail-closed assumptions."
    ++
      optional
        (
          ns.wireguard.endpointPinning.enable
          && socketNamespace != null
          && socketNamespace != "init"
          && !(namespaces ? ${socketNamespace})
        )
        "${p}.wireguard.endpointPinning.enable targets socket namespace ${socketNamespace}, which is not managed by services.vpnConfinement. Ensure that namespace exists before wireguard-${wg}.service starts."
    ++
      optional
        (
          config.networking.nftables.enable
          && config.networking.nftables.flushRuleset
          && (ns.wireguard.endpointPinning.enable || ns.derived.hostLink.enable)
        )
        "${p}: networking.nftables.flushRuleset = true removes the module's host tables (endpoint pinning, host-link forward guard) whenever nftables.service reloads. Set networking.nftables.flushRuleset = false.";

  serviceChecks =
    unitName: service:
    let
      s = "systemd.services.${unitName}";
      name = service.vpn.namespace;
      ns = cfg.namespaces.${toString name} or null;
      enforced = ns != null && ns.servicePolicy == "enforced";
      highAssurance = ns != null && ns.securityProfile == "highAssurance";
      validated = enforced || highAssurance;
      serviceConfig = service.serviceConfig or { };
      user = serviceConfig.User or null;
      root = audit.runsAsRoot config.users.users service;
      exceptions = builtins.filter (flag: service.vpn.${flag}) [
        "allowRoot"
        "allowUnsafeCapabilities"
        "allowPrivilegedCommands"
        "allowHostSockets"
      ];
      allowed = flag: !enforced && service.vpn.${flag};
      boundingSet = serviceConfig.CapabilityBoundingSet or null;
      emptyReset = value: builtins.isString value && lib.strings.trim value == "";
      clearsBoundingSet =
        emptyReset boundingSet
        || (builtins.isList boundingSet && boundingSet != [ ] && all emptyReset boundingSet);
      hostSockets = audit.unconfinedSockets services sockets unitName;
      families = lib.intersectLists riskyFamilies service.vpn.extraAddressFamilies;
    in
    attachmentChecks s "serviceConfig" service
    ++ [
      (check (!(serviceConfig.PrivateNetwork or false))
        "${s}.serviceConfig.PrivateNetwork conflicts with vpn-confinement namespace management; leave it unset."
      )
      (check
        (
          allowed "allowRoot"
          || !(
            builtins.isString user && (lib.hasInfix "%" user || builtins.match "[^[:space:]]*" user == null)
          )
        )
        "${s} requires a literal User without systemd specifiers or whitespace for non-root validation. Set a dedicated non-root User or use DynamicUser without User."
      )
      (check (allowed "allowRoot" || !root) (
        "${s} is in namespace ${toString name} and must run non-root, because a root process can leave confinement through root-owned host files and IPC. Set serviceConfig.DynamicUser = true or a dedicated non-root serviceConfig.User"
        + (
          if enforced then
            ". servicePolicy = enforced does not permit root exceptions."
          else
            ", or explicitly opt out with vpn.allowRoot = true."
        )
      ))
      (check (!validated || families == [ ])
        "${s}.vpn.extraAddressFamilies adds ${concatStringsSep ", " families}, which reach outside the namespace firewall or host-wide kernel state. highAssurance and servicePolicy = enforced reject them."
      )
    ]
    ++ optionals enforced [
      (check (exceptions == [ ])
        "${s} has servicePolicy = enforced and rejects service exception flags: ${concatStringsSep ", " exceptions}. Remove these flags and satisfy the service checks."
      )
      (check (clearsBoundingSet && audit.systemdWords (serviceConfig.AmbientCapabilities or [ ]) == [ ])
        "${s} has servicePolicy = enforced and requires empty CapabilityBoundingSet and AmbientCapabilities. Set CapabilityBoundingSet = \"\"; an empty list omits the clearing directive. Move privileged setup into a separate trusted unit."
      )
      (check (
        (serviceConfig.NoNewPrivileges or false) == true
      ) "${s} has servicePolicy = enforced and requires NoNewPrivileges = true.")
    ]
    ++ optionals (highAssurance && !enforced) [
      (check
        (
          service.vpn.allowUnsafeCapabilities
          || builtins.isString boundingSet
          || (builtins.isList boundingSet && boundingSet != [ ] && all builtins.isString boundingSet)
        )
        "${s} requires an explicit CapabilityBoundingSet assignment for highAssurance. An empty list omits the directive and leaves systemd's default bounding set. Set an empty string to clear capabilities or explicitly acknowledge the risk with vpn.allowUnsafeCapabilities in profile mode."
      )
    ]
    ++ optionals validated [
      (check (allowed "allowPrivilegedCommands" || !(serviceConfig.PermissionsStartOnly or false))
        "${s} requires PermissionsStartOnly to be unset or false. This legacy setting bypasses service sandboxing for lifecycle commands; move privileged setup into a separate trusted unit. ${
          if enforced then
            "servicePolicy = enforced does not permit command exceptions."
          else
            "highAssurance requires vpn.allowPrivilegedCommands = true to explicitly acknowledge this risk."
        }"
      )
      (check (allowed "allowUnsafeCapabilities" || !audit.unsafeCapabilities serviceConfig) (
        "${s} grants capabilities that can undermine confinement. "
        + (
          if enforced then
            "Remove capabilities; servicePolicy = enforced does not permit capability exceptions."
          else
            "Use canonical capability names, remove CAP_NET_ADMIN/CAP_SYS_ADMIN/CAP_NET_RAW or explicitly set vpn.allowUnsafeCapabilities = true."
        )
      ))
      (check (allowed "allowPrivilegedCommands" || audit.privilegedCommandPhases serviceConfig == [ ])
        "${s} has ${concatStringsSep "; " (audit.commandWarnings serviceConfig)}. Use a plain executable without privileged prefixes, or a separate trusted setup unit. ${
          if enforced then
            "servicePolicy = enforced does not permit command exceptions."
          else
            "highAssurance rejects these commands unless vpn.allowPrivilegedCommands = true explicitly acknowledges the risk."
        }"
      )
      (check (allowed "allowHostSockets" || hostSockets == [ ])
        "${s} has unverified host activation or inherited sockets: ${concatStringsSep ", " hostSockets}. Confine the sockets to the same namespace${
          if enforced then
            ". servicePolicy = enforced does not permit host socket exceptions."
          else
            " or explicitly set vpn.allowHostSockets = true."
        }"
      )
    ];

  # Checks shared by services and sockets.
  attachmentChecks =
    s: settings: unit:
    let
      name = unit.vpn.namespace;
      shown = if name == null then "<unset>" else name;
    in
    [
      (check (name != null)
        "${s}.vpn.enable requires vpn.namespace, or services.vpnConfinement.defaultNamespace (set automatically when exactly one namespace is enabled)."
      )
      (check (
        name == null || cfg.namespaces ? ${name}
      ) "${s}.vpn.namespace references unknown namespace ${shown}.")
      (check (
        name == null || !(cfg.namespaces ? ${name}) || cfg.namespaces.${name}.enable
      ) "${s}.vpn.namespace references disabled namespace ${shown}.")
      (check (name == null || (unit.${settings}.NetworkNamespacePath or null) == path name)
        "vpn-confinement owns ${s}.${settings}.NetworkNamespacePath; leave it unset or set it to ${path shown}."
      )
      (check
        (lib.elem (unit.unitConfig.JoinsNamespaceOf or null) [
          null
          ""
          [ ]
        ])
        "${s}.unitConfig.JoinsNamespaceOf conflicts with vpn-confinement namespace attachment; leave it unset."
      )
    ];

  socketChecks =
    socketName: socket:
    let
      s = "systemd.sockets.${socketName}";
      name = socket.vpn.namespace;
      target = audit.socketTarget socketName socket;
      targetName = lib.removeSuffix ".service" target;
      targetService = services.${targetName} or null;
      targetConfined = targetService != null && targetService.vpn.enable;
    in
    attachmentChecks s "socketConfig" socket
    ++ [
      (check (lib.hasSuffix ".service" target) "${s}.socketConfig.Service must reference a .service unit (got ${target}).")
      (check (targetService != null)
        "${s} references missing ${target}. Define systemd.services.${targetName} for vpn-enabled sockets."
      )
      (check targetConfined "${s}.vpn.enable requires systemd.services.${targetName}.vpn.enable = true so socket and service share the same namespace policy.")
      (check (!targetConfined || targetService.vpn.namespace == name)
        "${s}.vpn.namespace (${toString name}) must match systemd.services.${targetName}.vpn.namespace for ${lib.removeSuffix ".socket" socketName}.socket."
      )
    ];

  serviceWarnings =
    unitName: service:
    let
      s = "systemd.services.${unitName}";
      inherit (service) serviceConfig;
      ns = cfg.namespaces.${toString service.vpn.namespace} or null;
      validated = ns != null && (ns.servicePolicy == "enforced" || ns.securityProfile == "highAssurance");
      hostSockets = audit.unconfinedSockets services sockets unitName;
      families = lib.intersectLists riskyFamilies service.vpn.extraAddressFamilies;
      interfaces = serviceConfig.RestrictNetworkInterfaces or [ ];
    in
    optional (service.vpn.allowRoot && audit.runsAsRoot config.users.users service)
      "${s} runs as root with vpn.allowRoot = true. Root can leave confinement through root-owned host files and IPC; prefer serviceConfig.DynamicUser = true or a dedicated non-root serviceConfig.User."
    ++
      optional (!validated && families != [ ])
        "${s}.vpn.extraAddressFamilies adds ${concatStringsSep ", " families}, which reach outside the namespace firewall or host-wide kernel state."
    ++ optional (audit.unsafeCapabilities serviceConfig) "${s} grants unsafe or noncanonical capabilities, including CAP_NET_ADMIN/CAP_SYS_ADMIN/CAP_NET_RAW; a compromised process may bypass confinement."
    ++ map (warning: "${s} has ${warning}.") (audit.commandWarnings serviceConfig)
    ++
      optional (hostSockets != [ ])
        "${s} inherits host or unverified sockets: ${concatStringsSep ", " hostSockets}. Those descriptors may communicate outside the VPN."
    ++
      optional (interfaces != [ ] && interfaces != "")
        "${s}.RestrictNetworkInterfaces resolves interface names in the service manager's namespace and may block VPN traffic. Use namespace nftables for network policy.";

  # Units that join a managed namespace without vpn.enable get none of the
  # module's dependencies, hardening or checks.
  managedPaths = mapAttrsToList (name: _: path name) namespaces;
  rawJoinWarnings =
    kind: settings: units:
    mapAttrsToList
      (
        unitName: _:
        "systemd.${kind}.${unitName} joins a vpn-confinement namespace through NetworkNamespacePath without vpn.enable, so it gets none of the module's dependencies, hardening or checks. Set systemd.${kind}.${unitName}.vpn.enable = true and vpn.namespace instead."
      )
      (
        filterAttrs (
          unitName: unit:
          !unit.vpn.enable
          && !lib.hasPrefix "vpn-confinement-" unitName
          && any (value: lib.elem value managedPaths) (
            lib.toList (unit.${settings}.NetworkNamespacePath or null)
          )
        ) units
      );
in
{
  config = lib.mkMerge [
    {
      assertions = [
        (check (cfg.enable || (confined services == { } && confined sockets == { }))
          "vpn-enabled services or sockets require services.vpnConfinement.enable = true; refusing to run without confinement. Declare a namespace in services.vpnConfinement.namespaces; enable defaults to true once one exists."
        )
      ];
    }
    (lib.mkIf cfg.enable {
      assertions = [
        (check
          (all (name: builtins.match vpnLib.namespaceNamePattern name != null) (lib.attrNames cfg.namespaces))
          "services.vpnConfinement.namespaces keys must begin and end with an alphanumeric character, contain only [A-Za-z0-9_.-], and be at most 64 characters."
        )
        (check (
          cfg.defaultNamespace == null || cfg.namespaces ? ${cfg.defaultNamespace}
        ) "services.vpnConfinement.defaultNamespace must exist in services.vpnConfinement.namespaces.")
        (unique "WireGuard and host-link interface names" (
          concatMap (
            ns:
            [ ns.wireguard.interface ]
            ++ optionals ns.derived.hostLink.enable [
              ns.derived.hostLink.hostInterface
              ns.derived.hostLink.nsInterface
            ]
          ) (lib.attrValues namespaces)
        ))
        (unique "Host-link subnets" (
          concatMap (ns: optional ns.derived.hostLink.enable ns.derived.hostLink.subnetIPv4) (
            lib.attrValues namespaces
          )
        ))
        (unique "Endpoint-pinning fwMarks" (
          concatMap (ns: optional ns.wireguard.endpointPinning.enable ns.wireguard.endpointPinning.fwMark) (
            lib.attrValues namespaces
          )
        ))
      ]
      ++ concatMap (name: namespaceChecks name namespaces.${name}) (lib.attrNames namespaces)
      ++ lib.concatLists (mapAttrsToList serviceChecks (confined services))
      ++ lib.concatLists (mapAttrsToList socketChecks (confined sockets));

      warnings =
        lib.concatLists (mapAttrsToList namespaceWarnings namespaces)
        ++ lib.concatLists (mapAttrsToList serviceWarnings (confined services))
        ++ rawJoinWarnings "services" "serviceConfig" services
        ++ rawJoinWarnings "sockets" "socketConfig" sockets;
    })
  ];
}
