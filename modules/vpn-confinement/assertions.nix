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
  # Namespaces by WireGuard interface. A shared interface gets one message;
  # the checks that would only repeat it are skipped.
  interfaceUsers = lib.groupBy (name: namespaces.${name}.wireguard.interface) (
    lib.attrNames namespaces
  );
  shared = filterAttrs (_: users: lib.length users > 1) interfaceUsers;

  # Each namespace and each confined service yields { assertions; warnings; }.
  namespaceFindings =
    name: ns:
    let
      p = "services.vpnConfinement.namespaces.${name}";
      wg = ns.wireguard.interface;
      w = "networking.wireguard.interfaces.${wg}";
      wgConfig = wireguardInterfaces.${wg};
      peers = wgConfig.peers or [ ];
      highAssurance = ns.securityProfile == "highAssurance";
      allowHostnames = ns.wireguard.allowHostnameEndpoints;
      endpoints = builtins.filter (endpoint: endpoint != null) (map (peer: peer.endpoint or null) peers);
      parsed = map vpnLib.parseEndpoint endpoints;
      hostnames = map (peer: peer.endpoint) (builtins.filter hostnameEndpoint peers);
      # Hostnames without the opt-in get one message; the pinning and refresh
      # checks would only repeat it.
      rejectedHostnames = hostnames != [ ] && !allowHostnames;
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
      # Only an interface of this namespace alone, with peers and a key, makes
      # the WireGuard checks meaningful. Otherwise one message replaces their
      # cascade.
      usable =
        !(shared ? ${wg})
        && peers != [ ]
        && ((wgConfig.privateKeyFile or null) != null || (wgConfig.privateKey or null) != null);
      routes = (wgConfig.ips or [ ]) ++ concatMap (peer: peer.allowedIPs or [ ]) peers;
      ipv6Addresses = (vpnLib.splitFamilies (wgConfig.ips or [ ])).ipv6;
      ipv6PeerRanges = (vpnLib.splitFamilies (concatMap (peer: peer.allowedIPs or [ ]) peers)).ipv6;
      socketNamespace = ns.wireguard.socketNamespace;
    in
    {
      assertions = [
        (check (ns.dns.servers != [ ]) "${p}.dns.servers must be non-empty.")
        (check (
          ns.ipv6.mode == "tunnel" || (vpnLib.splitFamilies ns.dns.servers).ipv6 == [ ]
        ) "${p}.dns.servers cannot include IPv6 when ipv6.mode = \"disable\".")
        (check (
          ns.ipv6.mode == "tunnel" || (vpnLib.splitFamilies ns.egress.allowedCidrs).ipv6 == [ ]
        ) "${p}.egress.allowedCidrs cannot include IPv6 CIDRs when ipv6.mode = \"disable\".")
        (check (socketNamespace != name)
          "${p}.wireguard.socketNamespace must not be the confinement namespace itself; use null or \"init\"."
        )
        (check (
          ns.wireguard.peer == null || (ns.wireguard.privateKeyFile != null && ns.wireguard.addresses != [ ])
        ) "${p}.wireguard.peer requires wireguard.privateKeyFile and wireguard.addresses.")
        (check (shared ? ${wg} || usable)
          "${p}.wireguard.interface = \"${wg}\", but ${w} has no peers or private key. Set ${p}.wireguard.{privateKeyFile, addresses, peer}, define ${w} (see examples/transmission.nix), or point wireguard.interface at the interface you defined."
        )
        (check (ns.hostLink.hostIf == null && ns.hostLink.nsIf == null)
          "${p}.hostLink.hostIf and hostLink.nsIf were removed. The veth names are now derived from the namespace name (${vpnLib.hostLinkInterfaceName "host" name} and ${vpnLib.hostLinkInterfaceName "ns" name}); remove both settings and read derived.hostLink.hostInterface and derived.hostLink.nsInterface instead."
        )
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
        (check (!allowHostnames)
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
          (check ((wgConfig.socketNamespace or null) == socketNamespace)
            "services.vpnConfinement owns ${w}.socketNamespace; set ${p}.wireguard.socketNamespace instead (or leave it unset)."
          )
          (check (ipv6Addresses == [ ] || ns.ipv6.mode == "tunnel")
            "${p}.ipv6.mode = \"disable\" rejects the IPv6 tunnel addresses ${concatStringsSep ", " ipv6Addresses} in ${w}.ips (wireguard.addresses). Remove them, or set ipv6.mode = \"tunnel\"."
          )
          (check (ipv6PeerRanges == [ ] || ns.ipv6.mode == "tunnel" || !(wgConfig.allowedIPsAsRoutes or true))
            "${p}.ipv6.mode = \"disable\" rejects the IPv6 peer ranges ${concatStringsSep ", " (lib.unique ipv6PeerRanges)} in ${w}.peers.*.allowedIPs: the kernel refuses IPv6 routes in this namespace, so the peer unit would fail. Remove them (provider files often list ::/0), or set ipv6.mode = \"tunnel\"."
          )
          (check (all (endpoint: endpoint != null) parsed)
            "${p} requires ${w}.peers.*.endpoint to use a valid WireGuard endpoint syntax (IPv4:port, [IPv6]:port, or hostname:port)."
          )
          (check (!rejectedHostnames) (
            "${p}: ${w} has the hostname peer endpoint ${concatStringsSep ", " hostnames}. Use the endpoint's IP address instead; resolve it once, for example with `getent ahosts ${
              lib.head (lib.splitString ":" (lib.head (hostnames ++ [ "" ])))
            }`."
            +
              lib.optionalString (!highAssurance)
                " To keep the hostname, set ${p}.wireguard.allowHostnameEndpoints = true: the host resolver then sees the hostname, endpoint pinning turns off, and ${w} needs dynamicEndpointRefreshSeconds > 0 (the wireguard.peer shorthand sets it)."
          ))
          (check (!allowHostnames || all (peer: !hostnameEndpoint peer || refreshes peer) peers)
            "${p} allows hostname WireGuard endpoints only when effective dynamic endpoint refresh is enabled on ${w} (interface-level or per-peer dynamicEndpointRefreshSeconds > 0)."
          )
          (check (!highAssurance || (wgConfig.allowedIPsAsRoutes or true))
            "${p}.securityProfile = \"highAssurance\" requires ${w}.allowedIPsAsRoutes = true so peer routes remain installed inside the namespace."
          )
          (check (
            ns.ipv6.mode != "tunnel" || any (route: vpnLib.isIpv6 (lib.head (lib.splitString "/" route))) routes
          ) "${p}.ipv6.mode = \"tunnel\" requires IPv6 routes on ${w}.")
        ]
        ++ optionals (ns.wireguard.endpointPinning.enable && !rejectedHostnames) [
          (check (endpoints != [ ] && all (endpoint: vpnLib.isLiteralEndpoint endpoint) endpoints)
            "${p}.wireguard.endpointPinning.enable requires every peer in ${w} to have a literal IP endpoint. Give each peer an IP endpoint, or set endpointPinning.enable = false."
          )
          (check ((wgConfig.fwMark or null) == toString ns.wireguard.endpointPinning.fwMark)
            "${p}.wireguard.endpointPinning.enable requires ${w}.fwMark to match wireguard.endpointPinning.fwMark (${toString ns.wireguard.endpointPinning.fwMark}); leave the WireGuard fwMark unset or set the pinning mark to it."
          )
        ]
      );

      warnings =
        optional (allowHostnames && hostnames != [ ])
          "${p} uses hostname WireGuard peer endpoints on ${wg}. nixpkgs resolves them inside the confinement namespace, which works only through the host's nscd, so the host resolver sees the provider hostname. Literal IP endpoints avoid this."
        ++ optional ns.dns.allowHostResolverIPC "${p}.dns.allowHostResolverIPC = true: confined services resolve names through host nscd, systemd-resolved or D-Bus, so lookups leave outside the tunnel."
        ++
          optional (!highAssurance && (wgConfig.privateKey or null) != null)
            "${p} uses ${w}.privateKey. Inline WireGuard secrets land in the Nix store; prefer privateKeyFile or generatePrivateKeyFile."
        ++
          optional (!highAssurance && any (peer: (peer.presharedKey or null) != null) peers)
            "${p} uses an inline ${w}.peers.*.presharedKey. Inline WireGuard secrets land in the Nix store; prefer presharedKeyFile."
        ++
          optional (!highAssurance && !(wgConfig.allowedIPsAsRoutes or true))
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
            "${p}: networking.nftables.flushRuleset = true removes the module's host tables (endpoint pinning, host-link forward guard) whenever nftables.service reloads. Set networking.nftables.flushRuleset = false."
        ++ optional (
          ns.ingress.fromHost.tcp != null
        ) "${p}.ingress.fromHost.tcp is renamed to publishToHost.tcp; move the ports there."
        ++
          optional (ns.egress.allowEssentialIcmp != null)
            "${p}.egress.allowEssentialIcmp was removed and has no effect: ICMP errors for allowed connections are always accepted. Remove the setting.";
    };

  serviceFindings =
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
      capabilities = audit.capabilities serviceConfig;
      extraCapabilities = lib.subtractLists [ "CAP_NET_BIND_SERVICE" ] capabilities;
      hostSockets = audit.unconfinedSockets services sockets unitName;
      families = audit.addressFamilies serviceConfig;
      # Without a known namespace the module sets no families.
      riskyFamilies = ns != null && (families.unrestricted || families.risky != [ ]);
      familiesWarning = "${s}.serviceConfig.RestrictAddressFamilies ${
        if families.unrestricted then
          "is empty or a ~deny list, so it allows every address family"
        else
          "allows ${concatStringsSep ", " families.risky}"
      }; these reach outside the namespace firewall or host-wide kernel state.";
      # Module sandbox entries that the final serviceConfig lacks.
      missing = lib.concatLists (
        mapAttrsToList (
          key: entries:
          map (entry: "${key}=${entry}") (
            builtins.filter (entry: !lib.elem entry (lib.toList (serviceConfig.${key} or [ ]))) entries
          )
        ) service.vpn.sandbox
      );
      interfaces = serviceConfig.RestrictNetworkInterfaces or [ ];
    in
    {
      assertions =
        attachmentChecks s "serviceConfig" service
        ++ [
          (check (!audit.boolean (serviceConfig.PrivateNetwork or false))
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
          (check (!validated || !riskyFamilies)
            "${familiesWarning} highAssurance and servicePolicy = enforced reject this. Use an allow list without AF_BLUETOOTH, AF_PACKET and AF_VSOCK, in the service and in vpn.extraAddressFamilies."
          )
          (check (!validated || missing == [ ])
            "${s} drops vpn-confinement sandbox entries from its final serviceConfig: ${concatStringsSep ", " missing}. highAssurance and servicePolicy = enforced require them; add to these lists instead of replacing them with mkForce."
          )
        ]
        ++ optionals enforced [
          (check (exceptions == [ ])
            "${s} has servicePolicy = enforced and rejects service exception flags: ${concatStringsSep ", " exceptions}. Remove these flags and satisfy the service checks."
          )
          (check (clearsBoundingSet && audit.systemdWords (serviceConfig.AmbientCapabilities or [ ]) == [ ])
            "${s} has servicePolicy = enforced and requires empty CapabilityBoundingSet and AmbientCapabilities. Set CapabilityBoundingSet = \"\"; an empty list omits the clearing directive. Move privileged setup into a separate trusted unit."
          )
          (check (audit.boolean (
            serviceConfig.NoNewPrivileges or false
          )) "${s} has servicePolicy = enforced and requires NoNewPrivileges = true.")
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
          (check (service.vpn.allowUnsafeCapabilities || extraCapabilities == [ ])
            "${s} grants ${concatStringsSep ", " extraCapabilities}, which can undermine confinement. highAssurance allows only CAP_NET_BIND_SERVICE; remove the others or explicitly set vpn.allowUnsafeCapabilities = true."
          )
        ]
        ++ optionals validated [
          (check
            (allowed "allowPrivilegedCommands" || !audit.boolean (serviceConfig.PermissionsStartOnly or false))
            "${s} requires PermissionsStartOnly to be unset or false. This legacy setting bypasses service sandboxing for lifecycle commands; move privileged setup into a separate trusted unit. ${
              if enforced then
                "servicePolicy = enforced does not permit command exceptions."
              else
                "highAssurance requires vpn.allowPrivilegedCommands = true to explicitly acknowledge this risk."
            }"
          )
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

      warnings =
        optional (service.vpn.allowRoot && root)
          "${s} runs as root with vpn.allowRoot = true. Root can leave confinement through root-owned host files and IPC; prefer serviceConfig.DynamicUser = true or a dedicated non-root serviceConfig.User."
        ++ optional service.vpn.allowRootInHighAssurance "${s}.vpn.allowRootInHighAssurance is renamed to vpn.allowRoot, which applies in every profile; set vpn.allowRoot = true instead."
        ++ optional (!validated && riskyFamilies) familiesWarning
        # In validated namespaces an assertion reports these unless excepted.
        ++
          optional
            ((!validated || allowed "allowUnsafeCapabilities") && audit.unsafeCapabilities serviceConfig)
            "${s} grants ${concatStringsSep ", " capabilities}, which include capabilities that can leave confinement or noncanonical capability syntax; a compromised process may bypass confinement."
        # vpn.allowPrivilegedCommands acknowledges these commands.
        ++ optionals (!validated && !service.vpn.allowPrivilegedCommands) (
          map (warning: "${s} has ${warning}.") (audit.commandWarnings serviceConfig)
        )
        ++
          optional (hostSockets != [ ])
            "${s} inherits host or unverified sockets: ${concatStringsSep ", " hostSockets}. Those descriptors may communicate outside the VPN."
        ++
          optional (interfaces != [ ] && interfaces != "")
            "${s}.RestrictNetworkInterfaces resolves interface names in the service manager's namespace and may block VPN traffic. Use namespace nftables for network policy.";
    };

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

  findings =
    mapAttrsToList namespaceFindings namespaces ++ mapAttrsToList serviceFindings (confined services);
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
          lib.attrNames interfaceUsers
          ++ concatMap (
            ns:
            optionals ns.derived.hostLink.enable [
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
          concatMap (
            ns:
            optional (
              ns.wireguard.endpointPinning.enable && !(shared ? ${ns.wireguard.interface})
            ) ns.wireguard.endpointPinning.fwMark
          ) (lib.attrValues namespaces)
        ))
      ]
      ++ mapAttrsToList (
        interface: users:
        check false "Namespaces ${concatStringsSep ", " users} share WireGuard interface ${interface}; wireguard.interface defaults to \"wg0\". Give each namespace its own interface, for example services.vpnConfinement.namespaces.${lib.last users}.wireguard.interface = \"wg1\"."
      ) shared
      ++ concatMap (finding: finding.assertions) findings
      ++ lib.concatLists (mapAttrsToList socketChecks (confined sockets));

      warnings =
        concatMap (finding: finding.warnings) findings
        ++ rawJoinWarnings "services" "serviceConfig" services
        ++ rawJoinWarnings "sockets" "socketConfig" sockets;
    })
  ];
}
