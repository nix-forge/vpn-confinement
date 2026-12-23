# Cross-option checks. Format checks live in the option types (types.nix).
{
  lib,
  config,
  pkgs,
  ...
}:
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
  hostForwards = ns: lib.unique ns.publishToLocalhost.tcp ++ lib.unique ns.publishToLan.tcp;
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
    values: lib.attrNames (filterAttrs (_: same: lib.length same > 1) (lib.groupBy toString values));
  unique =
    what: values:
    check (duplicates values == [ ])
      "${what} must be unique across enabled namespaces; duplicated: ${concatStringsSep ", " (duplicates values)}.";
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
      wgConfig = wireguardInterfaces.${wg} or { };
      peers = wgConfig.peers or [ ];
      highAssurance = ns.securityProfile == "highAssurance";
      fromFile = ns.wireguard.configFile != null;
      allowHostnames = ns.wireguard.allowHostnameEndpoints;
      endpoints = lib.remove null (map (peer: peer.endpoint or null) peers);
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
      keyPaths = lib.remove null (
        [ (wgConfig.privateKeyFile or null) ] ++ map (peer: peer.presharedKeyFile or null) peers
      );
      # Only an interface of this namespace alone, with peers and a key, makes
      # the WireGuard checks meaningful. Otherwise one message replaces their
      # cascade.
      usable =
        !fromFile
        && !(shared ? ${wg})
        && peers != [ ]
        && ((wgConfig.privateKeyFile or null) != null || (wgConfig.privateKey or null) != null);
      routes = (wgConfig.ips or [ ]) ++ concatMap (peer: peer.allowedIPs or [ ]) peers;
      ipv6Addresses = (vpnLib.splitFamilies (wgConfig.ips or [ ])).ipv6;
      ipv6PeerRanges = (vpnLib.splitFamilies (concatMap (peer: peer.allowedIPs or [ ]) peers)).ipv6;
      socketNamespace = ns.wireguard.socketNamespace;
      hostResolverPorts = lib.intersectLists [ 53 853 ] ns.connectToHost.tcp;
      connectClash = lib.unique (
        lib.intersectLists ns.connectToHost.tcp (
          ns.publishToHost.tcp ++ map (entry: entry.port) (hostForwards ns) ++ ns.ingress.fromTunnel.tcp
        )
      );
    in
    {
      assertions = [
        (check (
          fromFile || ns.dns.servers != [ ]
        ) "${p}.dns.servers must be non-empty, unless wireguard.configFile is set.")
        (check
          (
            !fromFile
            || (
              ns.wireguard.peer == null
              && ns.wireguard.privateKeyFile == null
              && ns.wireguard.addresses == [ ]
              && ns.wireguard.mtu == null
              && !(wireguardInterfaces ? ${wg})
            )
          )
          "${p}.wireguard.configFile already defines the tunnel. Remove wireguard.{privateKeyFile, addresses, mtu, peer} and ${w}, or remove configFile."
        )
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
        (check
          (
            ns.wireguard.peer == null
            || ns.wireguard.privateKeyFile == null
            || shared ? ${wg}
            || (
              wgConfig.privateKeyFile == ns.wireguard.privateKeyFile
              && wgConfig.ips == ns.wireguard.addresses
              &&
                map (peer: { inherit (peer) publicKey endpoint; }) peers
                == [ { inherit (ns.wireguard.peer) publicKey endpoint; } ]
            )
          )
          "${p}.wireguard.peer is ignored because ${w} also sets privateKeyFile, ips or peers. Use either the wireguard.peer shorthand or ${w}, not both."
        )
        (check (connectClash == [ ])
          "${p}.connectToHost.tcp ports ${concatStringsSep ", " (map toString connectClash)} are also listeners in publishToHost.tcp, publishToLocalhost.tcp, publishToLan.tcp or ingress.fromTunnel.tcp. A port in the namespace cannot both reach a host service and accept connections; use different ports."
        )
        (check (hostResolverPorts == [ ] || ns.dns.allowHostResolverIPC)
          "${p}.connectToHost.tcp includes the resolver ports ${concatStringsSep ", " (map toString hostResolverPorts)}: a host resolver reached through them resolves names outside the tunnel and bypasses dns.mode = \"strict\". Remove them${
            lib.optionalString (
              !highAssurance
            ) ", or set dns.allowHostResolverIPC = true to accept host name resolution"
          }."
        )
        (check (shared ? ${wg} || usable || fromFile)
          "${p}.wireguard.interface = \"${wg}\", but ${w} has no peers or private key. Set ${p}.wireguard.configFile to your provider's file, set wireguard.{privateKeyFile, addresses, peer}, define ${w} (see examples/transmission.nix), or point wireguard.interface at the interface you defined."
        )
        (check (ns.hostLink.hostIf == null && ns.hostLink.nsIf == null)
          "${p}.hostLink.hostIf and hostLink.nsIf were removed. The veth names are now derived from the namespace name (${vpnLib.hostLinkInterfaceName "host" name} and ${vpnLib.hostLinkInterfaceName "ns" name}); remove both settings and read derived.hostLink.hostInterface and derived.hostLink.nsInterface instead."
        )
      ]
      ++ optionals highAssurance [
        (check (!fromFile)
          "${p}.securityProfile = \"highAssurance\" rejects wireguard.configFile, because the file is read at run time and cannot be checked when you build. Use wireguard.{privateKeyFile, addresses, peer}."
        )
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
            "${p}: ${w} has the hostname peer endpoint ${concatStringsSep ", " hostnames}. Use the endpoint's IP address instead; resolve it once, for example with `getent ahostsv4 ${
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
        # The allow* opt-ins acknowledge their risk and add no warning.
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
      exceptions = builtins.filter (flag: service.vpn.${flag}) audit.exceptionFlags;
      allowed = flag: !enforced && service.vpn.${flag};
      hint =
        flag:
        if enforced then
          "servicePolicy = enforced does not permit vpn.${flag}."
        else
          "Set vpn.${flag} = true to acknowledge the risk.";
      boundingSet = serviceConfig.CapabilityBoundingSet or null;
      emptyReset = value: builtins.isString value && lib.strings.trim value == "";
      clearsBoundingSet =
        emptyReset boundingSet
        || (builtins.isList boundingSet && boundingSet != [ ] && all emptyReset boundingSet);
      capabilities = audit.capabilities serviceConfig;
      extraCapabilities = lib.subtractLists [ "CAP_NET_BIND_SERVICE" ] capabilities;
      hostSockets =
        audit.unconfinedSockets services sockets unitName
        ++ audit.hostPathAccess service.vpn.sandbox serviceConfig;
      commands = audit.commandWarnings serviceConfig;
      families = audit.addressFamilies serviceConfig;
      # Module sandbox entries that the final serviceConfig lacks.
      missing = lib.concatLists (
        mapAttrsToList (
          key: entries:
          map (entry: "${key}=${entry}") (
            builtins.filter (entry: !lib.elem entry (lib.toList (serviceConfig.${key} or [ ]))) entries
          )
        ) service.vpn.sandbox
      );
      # Units outside this namespace that run as the same account: User=,
      # the DynamicUser name that template instances and User= share, or a
      # numeric User that may be the account's uid.
      account = audit.accountName service;
      sharedWith = lib.attrNames (
        filterAttrs (
          _: unit:
          (unit.enable or true)
          && !(unit.vpn.enable && unit.vpn.namespace == name)
          && (audit.accountName unit == account || audit.sharesUid config.users.users service unit)
        ) services
      );
      privatePIDs = audit.boolean (serviceConfig.PrivatePIDs or false);
      protectProc = toString (lib.last ([ "default" ] ++ lib.toList (serviceConfig.ProtectProc or [ ])));
      numericUid = audit.numericUid service;
      groups = audit.privilegedGroups config.users.users service;
      libraryPath = service.environment.LD_LIBRARY_PATH or null;
      interfaces = serviceConfig.RestrictNetworkInterfaces or [ ];
      # /run paths the service names but cannot see in its private /run.
      # Host paths can only be bound read-only; a PID file or a writable
      # path belongs in the service's own RuntimeDirectory.
      hiddenRuntime = optionals (ns != null) (
        builtins.filter (reference: !audit.runtimeVisible serviceConfig reference.path) (
          audit.runtimeReferences service.environment serviceConfig
        )
      );
      writable =
        reference:
        lib.elem reference.field [
          "PIDFile"
          "ReadWritePaths"
        ];
      hiddenPaths = references: lib.unique (map (reference: reference.path) references);
      # The top-level directory of each path under /run; a file directly in
      # /run moves into a directory named after the unit.
      topLevel =
        own: path:
        let
          parts = lib.splitString "/" (lib.removePrefix "/run/" path);
        in
        if own && builtins.length parts == 1 then audit.unitUser unitName else builtins.head parts;
      suggestion =
        own: references:
        concatStringsSep " " (
          lib.unique (
            map (
              reference: builtins.toJSON (lib.optionalString (!own) "/run/" + topLevel own reference.path)
            ) references
          )
        );
      # A bind source listed again in ReadWritePaths or ReadOnlyPaths does not
      # exist in the private /run; the bind already sets the access mode.
      sources = audit.bindSources serviceConfig;
      boundAgain = builtins.filter (
        reference:
        lib.elem reference.field [
          "ReadWritePaths"
          "ReadOnlyPaths"
        ]
        && builtins.any (
          source: source == reference.path || lib.hasPrefix "${source}/" reference.path
        ) sources
      ) hiddenRuntime;
      hiddenRest = lib.subtractLists boundAgain hiddenRuntime;
      hiddenHost = builtins.filter (reference: !writable reference) hiddenRest;
      hiddenOwn = builtins.filter writable hiddenRest;
      unitPath = "systemd.services.${lib.strings.escapeNixIdentifier unitName}";
      # dns.allowHostResolverIPC is the explicit exception for resolvers.
      refusedPaths = builtins.filter audit.hostIPCOverlap service.vpn.hostRuntimePaths;
      # Validated namespaces reject these; balanced namespaces warn. An
      # exception flag allows the risk outside enforced and silences it.
      risks =
        map
          (
            risk:
            if risk ? flag then
              "${risk.message} ${hint risk.flag}"
            else
              risk.message
              + lib.optionalString validated " highAssurance and servicePolicy = enforced reject this."
          )
          (
            builtins.filter (risk: risk.when && !(risk ? flag && allowed risk.flag)) [
              {
                # Without a known namespace the module sets no families.
                when = ns != null && (families.unrestricted || families.risky != [ ]);
                message = "${s}.serviceConfig.RestrictAddressFamilies ${
                  if families.unrestricted then
                    "is empty or a ~deny list, so it allows every address family"
                  else
                    "allows ${concatStringsSep ", " families.risky}"
                }; these reach outside the namespace firewall or host-wide kernel state. Use an allow list without AF_BLUETOOTH, AF_PACKET and AF_VSOCK.";
              }
              {
                when = missing != [ ];
                message = "${s} drops vpn-confinement sandbox entries from its final serviceConfig: ${concatStringsSep ", " missing}. Add to these lists instead of replacing them with mkForce.";
              }
              {
                when = !root && numericUid != null;
                message = "${s} sets the numeric User ${toString account}, so the login-user, privileged-group and shared-account checks cannot match it to an account. Use a named account from users.users, or DynamicUser = true.";
              }
              {
                when = !root && audit.loginUser config.users.users service;
                message = "${s} runs as login user ${toString account}, whose user manager (/run/user, systemd-run --user) runs commands outside the namespace. Use DynamicUser = true or a dedicated system user.";
              }
              {
                # PrivatePIDs hides the other units' processes; shared files
                # remain, as with any shared user (documented).
                when = !root && sharedWith != [ ] && !privatePIDs;
                message = "${s} shares the account ${toString account} with units outside the namespace (${concatStringsSep ", " sharedWith}) and runs with PrivatePIDs off, so it can reach their processes, which use another network. Leave PrivatePIDs on, or give the confined service its own user.";
              }
              {
                # Without its own PID namespace the service sees the host's
                # /proc; only hidepid keeps other users' entries out of it.
                when =
                  !privatePIDs
                  && !lib.elem protectProc [
                    "invisible"
                    "ptraceable"
                    "noaccess"
                  ];
                message = "${s} runs with PrivatePIDs off and ProtectProc = \"${protectProc}\", so it can read other users' processes in /proc, including /proc/<pid>/net with the host's addresses and connections. Set ProtectProc = \"invisible\", or leave PrivatePIDs on.";
              }
              {
                when = toString (serviceConfig.PAMName or "") != "";
                message = "${s} sets PAMName, which opens a login session for its user and can start that user's manager (user@.service) outside the namespace. Remove PAMName.";
              }
              {
                when = !root && groups != [ ];
                message = "${s} runs with the privileged groups ${concatStringsSep ", " groups} (Group, SupplementaryGroups or the user's groups), which control the host or start containers outside the namespace. Remove them.";
              }
              {
                when = !validated && audit.unsafeCapabilities serviceConfig;
                flag = "allowUnsafeCapabilities";
                message = "${s} grants ${concatStringsSep ", " capabilities}; these include capabilities that can leave confinement, or syntax the check cannot read.";
              }
              {
                when = audit.boolean (serviceConfig.PermissionsStartOnly or false);
                flag = "allowPrivilegedCommands";
                message = "${s} sets PermissionsStartOnly, which runs lifecycle commands outside the sandbox. Move privileged setup into a separate trusted unit.";
              }
              {
                when = commands != [ ];
                flag = "allowPrivilegedCommands";
                message = "${s} has ${concatStringsSep "; " commands}. Use a plain executable, or a separate trusted setup unit.";
              }
              {
                when = hostSockets != [ ];
                flag = "allowHostSockets";
                message = "${s} reaches host sockets outside namespace ${toString name}: ${concatStringsSep ", " hostSockets}. Confine activation sockets to the same namespace, keep OpenFile= and Standard*=file: targets under /var/log or /var/lib, do not bind /run itself, host IPC under it or other paths the sandbox masks, write these paths without quotes, escapes or specifiers, and do not set RootDirectory or RootImage.";
              }
            ]
          );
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
          (check (refusedPaths == [ ])
            "${s}.vpn.hostRuntimePaths includes ${concatStringsSep ", " refusedPaths}, which reaches a host resolver, service manager, container engine or network manager that acts outside the tunnel. Remove it${
              lib.optionalString (
                !highAssurance
              ) "; to accept host name resolution, set dns.allowHostResolverIPC = true on the namespace instead"
            }."
          )
          (check (allowed "allowRoot" || !root)
            "${s} is in namespace ${toString name} and must run non-root, because a root process can leave confinement through root-owned host files and IPC. Set serviceConfig.DynamicUser = true or a dedicated non-root serviceConfig.User. ${hint "allowRoot"}"
          )
        ]
        ++ optionals validated (map (check false) risks)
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
        ];

      warnings =
        optionals (!validated) risks
        ++ optional service.vpn.allowRootInHighAssurance "${s}.vpn.allowRootInHighAssurance is renamed to vpn.allowRoot, which applies in every profile; set vpn.allowRoot = true instead."
        ++
          optional (service.vpn.extraAddressFamilies != [ ])
            "${s}.vpn.extraAddressFamilies is deprecated: serviceConfig.RestrictAddressFamilies merges with the module's list, which already has AF_UNIX, AF_INET and, with ipv6.mode = \"tunnel\", AF_INET6. Move any other families there."
        ++
          optional
            (!service.vpn.allowPrivilegedCommands && lib.toList (serviceConfig.ExecStart or [ ]) == [ ])
            "${s} has no ExecStart in Nix; its command comes from a packaged unit (systemd.packages), which vpn-confinement cannot check. Review that unit's Exec and socket settings, or set vpn.allowPrivilegedCommands = true to acknowledge the risk."
        ++
          optional (libraryPath != null && !lib.hasInfix "vpn-confinement-nss-systemd" (toString libraryPath))
            "${s}.environment.LD_LIBRARY_PATH replaces the module's nss-systemd path, so DynamicUser and userdb names no longer resolve inside the namespace. Append ${vpnLib.nssSystemd pkgs config.systemd.package}/lib to it."
        ++
          optional (hiddenHost != [ ])
            "${s} names ${concatStringsSep ", " (hiddenPaths hiddenHost)}, which it cannot see: confined services get an empty read-only /run with only their RuntimeDirectory, credentials and bound paths. If it needs that host socket or file, bind it with ${unitPath}.vpn.hostRuntimePaths = [ ${suggestion false hiddenHost} ]; and order the service after the unit that provides it, with bindsTo or partOf, so a missing or recreated directory restarts it."
        ++
          optional (boundAgain != [ ])
            "${s} lists the bind sources ${concatStringsSep ", " (hiddenPaths boundAgain)} in ReadWritePaths or ReadOnlyPaths, but they do not exist in its private /run. Remove them there: BindPaths already makes the destination writable, and BindReadOnlyPaths read-only."
        ++
          optional (hiddenOwn != [ ])
            "${s} writes ${concatStringsSep ", " (hiddenPaths hiddenOwn)} (PIDFile or ReadWritePaths), but its /run is read-only and host paths are bound read-only. Use its own runtime directory, ${unitPath}.serviceConfig.RuntimeDirectory = [ ${suggestion true hiddenOwn} ];, and keep these paths in it."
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
    ]
    # Every profile, no exception: the private /run is what keeps host
    # sockets such as nscd out of reach.
    ++ map (
      overlay:
      check false "${s}.${settings}.${overlay.key} mounts ${overlay.entry} over the private /run that vpn-confinement gives confined services; systemd would then drop it and expose host sockets such as nscd. Bind only the paths it needs: vpn.hostRuntimePaths for host sockets, RuntimeDirectory for its own files."
    ) (audit.runOverlays (unit.${settings} or { }));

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
          (all (name: builtins.match vpnLib.namespaceNamePattern name != null && name != "init") (
            lib.attrNames cfg.namespaces
          ))
          "services.vpnConfinement.namespaces keys must begin and end with an alphanumeric character, contain only [A-Za-z0-9_.-], and be at most 64 characters. \"init\" is reserved: nixpkgs WireGuard treats it as the host namespace."
        )
        (check (
          cfg.defaultNamespace == null || cfg.namespaces ? ${cfg.defaultNamespace}
        ) "services.vpnConfinement.defaultNamespace must exist in services.vpnConfinement.namespaces.")
        (check (namespaces == { } || !config.networking.wireguard.useNetworkd)
          "services.vpnConfinement moves WireGuard interfaces into namespaces, which only the scripted WireGuard backend supports; set networking.wireguard.useNetworkd = false. Host networking can stay on systemd-networkd."
        )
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
        (unique "Host ports in publishToLocalhost.tcp and publishToLan.tcp (which includes localhost)" (
          concatMap (ns: map (entry: entry.hostPort) (hostForwards ns)) (lib.attrValues namespaces)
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
