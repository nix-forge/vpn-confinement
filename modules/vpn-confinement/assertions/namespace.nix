# Checks of each enabled namespace and its WireGuard interface.
{
  lib,
  config,
  # An assertion with its message.
  check,
  # The enabled namespaces, and the interfaces that several of them name.
  namespaces,
  shared,
  # The ports of a namespace that sockets on the host proxy.
  proxiedPorts,
}:
let
  inherit (lib)
    all
    any
    concatMap
    concatStringsSep
    optional
    optionals
    ;
  addresses = import ../addresses.nix { inherit lib; };
  names = import ../names.nix { inherit lib; };
  wireguardInterfaces = config.networking.wireguard.interfaces;
  hostnameEndpoint =
    peer:
    let
      endpoint = peer.endpoint or null;
    in
    endpoint != null && (addresses.parseEndpoint endpoint).family or null == "dns";

  findings = lib.mapAttrsToList checkNamespace namespaces;
  checkNamespace =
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
      parsed = map addresses.parseEndpoint endpoints;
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
      ipv6Addresses = (addresses.splitFamilies (wgConfig.ips or [ ])).ipv6;
      ipv6PeerRanges = (addresses.splitFamilies (concatMap (peer: peer.allowedIPs or [ ]) peers)).ipv6;
      socketNamespace = names.socketNamespace ns;
      lanPorts = lib.unique ns.connectToLan.tcp;
      hostResolverPorts = lib.intersectLists [ 53 853 ] (
        ns.connectToHost.tcp ++ map (entry: entry.port) lanPorts
      );
      localPorts = lib.unique ns.connectToHost.tcp ++ map (entry: entry.localPort) lanPorts;
      repeatedPorts = lib.unique (
        builtins.filter (port: lib.count (other: other == port) localPorts > 1) localPorts
      );
      announced = builtins.filter (entry: entry.mdns != null) ns.publishToLan.tcp;
      connectClash = lib.unique (
        lib.intersectLists localPorts (
          ns.publishToHost.tcp ++ map (entry: entry.port) (proxiedPorts ns) ++ ns.ingress.fromTunnel.tcp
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
          ns.ipv6.mode == "tunnel" || (addresses.splitFamilies ns.dns.servers).ipv6 == [ ]
        ) "${p}.dns.servers cannot include IPv6 when ipv6.mode = \"disable\".")
        (check (
          ns.ipv6.mode == "tunnel" || (addresses.splitFamilies ns.egress.allowedCidrs).ipv6 == [ ]
        ) "${p}.egress.allowedCidrs cannot include IPv6 CIDRs when ipv6.mode = \"disable\".")
        (check (ns.wireguard.socketNamespace != name)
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
          "${p}.connectToHost.tcp or connectToLan.tcp ports ${concatStringsSep ", " (map toString connectClash)} are also listeners in publishToHost.tcp, publishToLocalhost.tcp, publishToLan.tcp or ingress.fromTunnel.tcp. A port in the namespace cannot both lead outside and accept connections; use different ports."
        )
        (check (repeatedPorts == [ ])
          "${p}.connectToHost.tcp and connectToLan.tcp use the namespace ports ${concatStringsSep ", " (map toString repeatedPorts)} more than once. Set another localPort in connectToLan.tcp."
        )
        (check
          (
            announced == [ ]
            || (
              config.services.avahi.enable
              && !config.services.avahi.settings.publish.disable-publishing
              # Without it, the name of the host in the announcement has no address.
              && config.services.avahi.settings.publish.publish-addresses
            )
          )
          "${p}.publishToLan.tcp with mdns needs the host's Avahi, which announces the port. Set services.avahi.enable = true, and in services.avahi.settings.publish, disable-publishing = false and publish-addresses = true."
        )
        (check (hostResolverPorts == [ ] || ns.dns.allowHostResolverIPC)
          "${p}.connectToHost.tcp or connectToLan.tcp includes the resolver ports ${concatStringsSep ", " (map toString hostResolverPorts)}: a resolver reached through them resolves names outside the tunnel and bypasses dns.mode = \"strict\". Remove them${
            lib.optionalString (
              !highAssurance
            ) ", or set dns.allowHostResolverIPC = true to accept host name resolution"
          }."
        )
        (check (shared ? ${wg} || usable || fromFile)
          "${p}.wireguard.interface = \"${wg}\", but ${w} has no peers or private key. Set ${p}.wireguard.configFile to your provider's file (see examples/transmission.nix), set wireguard.{privateKeyFile, addresses, peer}, define ${w}, or point wireguard.interface at the interface you defined."
        )
        (check (ns.hostLink.hostIf == null && ns.hostLink.nsIf == null)
          "${p}.hostLink.hostIf and hostLink.nsIf were removed. The veth names are now derived from the namespace name (${names.hostLinkInterface "host" name} and ${names.hostLinkInterface "ns" name}); remove both settings and read derived.hostLink.hostInterface and derived.hostLink.nsInterface instead."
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
          (check ((wgConfig.socketNamespace or null) == ns.wireguard.socketNamespace)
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
            "${p}: ${w} has the host name ${concatStringsSep ", " hostnames} as peer endpoint. Use the endpoint's IP address instead; resolve it once, for example with `getent ahostsv4 ${
              lib.head (lib.splitString ":" (lib.head (hostnames ++ [ "" ])))
            }`."
            +
              lib.optionalString (!highAssurance)
                " To keep the host name, set ${p}.wireguard.allowHostnameEndpoints = true: the host resolver then sees it, endpoint pinning turns off, and ${w} needs dynamicEndpointRefreshSeconds > 0 (the wireguard.peer shorthand sets it)."
          ))
          (check (!allowHostnames || all (peer: !hostnameEndpoint peer || refreshes peer) peers)
            "${p} allows host names as WireGuard endpoints only when effective dynamic endpoint refresh is enabled on ${w} (interface-level or per-peer dynamicEndpointRefreshSeconds > 0)."
          )
          (check (!highAssurance || (wgConfig.allowedIPsAsRoutes or true))
            "${p}.securityProfile = \"highAssurance\" requires ${w}.allowedIPsAsRoutes = true so peer routes remain installed inside the namespace."
          )
          (check (
            ns.ipv6.mode != "tunnel"
            || any (route: addresses.isIpv6 (lib.head (lib.splitString "/" route))) routes
          ) "${p}.ipv6.mode = \"tunnel\" requires IPv6 routes on ${w}.")
        ]
        ++ optionals (ns.wireguard.endpointPinning.enable && !rejectedHostnames) [
          (check (endpoints != [ ] && all (endpoint: addresses.isLiteralEndpoint endpoint) endpoints)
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
              ns.wireguard.endpointPinning.enable && socketNamespace != null && !(namespaces ? ${socketNamespace})
            )
            "${p}.wireguard.endpointPinning.enable targets socket namespace ${socketNamespace}, which is not managed by services.vpnConfinement. Ensure that namespace exists before ${names.wireguardUnit ns}.service starts."
        ++
          optional
            (
              config.networking.nftables.enable
              && config.networking.nftables.flushRuleset
              && (ns.wireguard.endpointPinning.enable || ns.derived.hostLink.enable)
            )
            "${p}: networking.nftables.flushRuleset = true removes the module's host tables (endpoint pinning and host link) whenever nftables.service reloads. Set networking.nftables.flushRuleset = false."
        ++ optional (
          ns.ingress.fromHost.tcp != null
        ) "${p}.ingress.fromHost.tcp is renamed to publishToHost.tcp; move the ports there."
        ++
          optional (ns.egress.allowEssentialIcmp != null)
            "${p}.egress.allowEssentialIcmp was removed and has no effect: ICMP errors for allowed connections are always accepted. Remove the setting.";
    };
in
{
  assertions = concatMap (finding: finding.assertions) findings;
  warnings = concatMap (finding: finding.warnings) findings;
}
