# Every name the module derives: units, paths, nftables tables, interfaces and
# marks. A unit, table or path is named here once, so the modules, the doctor's
# manifest and the settings of the Rust programs cannot disagree about it. The
# exception is the names of the nftables sets that wireguard.configFile fills:
# nftables.nix declares them, packages/config-file fills them, and the eval
# check loads both.
# Unit names have no ".service" suffix, so they can also be attribute names.
{ lib }:
let
  inherit (builtins) hashString substring;
  shortHash = value: substring 0 12 (hashString "sha256" value);
  hashInt = value: lib.fromHexString (substring 0 8 (hashString "sha256" value));
in
rec {
  namespaceNamePattern = "[A-Za-z0-9]([A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?";
  interfaceNamePattern = "[A-Za-z0-9]([A-Za-z0-9_.-]{0,13}[A-Za-z0-9])?";

  # Units, one per namespace.
  netnsUnit = name: "vpn-confinement-netns@${name}";
  configFileUnit = name: "vpn-confinement-config-file@${name}";
  endpointPinningUnit = name: "vpn-confinement-endpoint-pinning@${name}";
  endpointResolverUnit = name: "vpn-confinement-endpoint-resolver@${name}";
  portForwardingUnit = name: "vpn-confinement-port-forwarding@${name}";
  # A path unit and its service.
  portChangedUnit = name: "vpn-confinement-port-changed@${name}";
  # The nixpkgs name, also when config-file.nix defines the tunnel: the service
  # creates the interface, and the target of the same name is reached when its
  # peers and routes are set.
  wireguardUnit = ns: "wireguard-${ns.wireguard.interface}";
  # What to order after so that the peers and routes are set. The target alone
  # is not enough: it stays active while the units it wants restart, and an
  # active unit holds nothing back. A peer with allowHostnameEndpoints sets its
  # routes only once the name resolves, and nothing waits for that.
  tunnelReady =
    targets: ns:
    let
      target = wireguardUnit ns;
    in
    [ "${target}.target" ] ++ targets.${target}.wants or [ ];

  # A socket and its service per proxied port, by option: connect-host,
  # connect-lan, publish-localhost or publish-lan, and the port it listens on.
  proxyUnit =
    kind: name: port:
    "vpn-confinement-${kind}@${name}-${toString port}";
  proxyUser = unit: "vpnc-proxy-${shortHash unit}";
  portForwardingUser = name: "vpnc-port-${shortHash name}";

  # Paths.
  netnsPath = name: "/run/netns/${name}";
  # Podman's name for a namespace that it joins.
  containerNetwork = name: "ns:${netnsPath name}";
  # Under /etc. A fixed path, so that a policy change does not change the unit.
  # systemd then reloads it, and the tunnel and its services keep running.
  policyFile = name: "vpn-confinement/${name}/policy.nft";
  # Under /run. What wireguard.configFile says is known only at run time: the
  # config-file unit keeps it here, in one file for each reader.
  configFileRuntimeDirectory = name: "vpn-confinement/${name}";
  configFileDirectory = name: "/run/${configFileRuntimeDirectory name}";
  configFileOutputs =
    name:
    lib.mapAttrs (_: file: "${configFileDirectory name}/${file}") {
      # For the confined services.
      resolvConf = "resolv.conf";
      # For the namespace firewall and the pinning table: elements of their sets.
      dnsElements = "dns.nft";
      endpointElements = "endpoints.nft";
      # For the tunnel: wg setconf, and ip -batch.
      wireguard = "wireguard.conf";
      interface = "interface.batch";
      # For the endpoint resolver. Absent when no endpoint is a host name.
      endpoints = "endpoints.json";
    };
  # Also under /run, but written by an unprivileged unit, so apart from the keys.
  portForwardingRuntimeDirectory = name: "vpn-confinement-port/${name}";
  portForwardingOutputs =
    name:
    lib.mapAttrs (_: file: "/run/${portForwardingRuntimeDirectory name}/${file}") {
      # EnvironmentFile of the services that get the port.
      environment = "environment";
      # Opens the port again after the firewall was replaced.
      rules = "rules.nft";
      # Exists when running services have to read the environment again.
      changed = "changed";
    };

  # nftables tables of family inet. The first is the only table in its
  # namespace; the others share the host's with everything else there.
  namespaceTable = "vpnc";
  forwardedPortsSet = "forwarded_ports";
  endpointPinningTable = name: "vpn-confinement-endpoint-pinning-${name}";
  hostLinkTable = name: "vpn-confinement-host-link-${name}";

  # Interface names have at most 15 characters, hence the hash.
  hostLinkInterface =
    side: name: "${if side == "host" then "vh" else "vn"}-${shortHash "${side}:${name}"}";

  endpointPinningMark = interface: lib.mod (hashInt interface) 4294967294 + 1;

  # A deterministic /30 in 169.254.0.0/16 that avoids the reserved first and
  # last /24 (RFC 3927) and the /30 that holds the 169.254.169.254 metadata
  # address. Unaffected names keep the subnet they had before.
  hostLinkSubnet =
    name:
    let
      index = lib.mod (hashInt name) 16384;
      third = index / 64;
      fourth = lib.mod index 64 * 4;
      reserved = third == 0 || third == 255 || (third == 169 && fourth == 252);
    in
    if reserved then hostLinkSubnet "${name}#" else "169.254.${toString third}.${toString fourth}/30";

  # The namespace that sends the encrypted traffic, or null for the host's.
  # nixpkgs spells the host's as null or "init".
  socketNamespace =
    ns: if ns.wireguard.socketNamespace == "init" then null else ns.wireguard.socketNamespace;
}
