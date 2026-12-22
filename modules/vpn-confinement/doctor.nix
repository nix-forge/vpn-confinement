{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vpnConfinement;
  policies = import ./nftables.nix { inherit lib pkgs; };
  vpnLib = import ./lib.nix { inherit lib; };
  namespaces = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;
  members =
    name: units: lib.filterAttrs (_: unit: unit.vpn.enable && unit.vpn.namespace == name) units;
  # The generated file the module binds over /etc/resolv.conf, or null.
  resolvConfSource =
    unit:
    lib.findFirst (source: source != null) null (
      map (
        path:
        let
          found = builtins.match "-?([^: ]+):/etc/resolv[.]conf(:[^ ]*)?" path;
        in
        if found == null then null else builtins.head found
      ) (lib.concatMap (lib.splitString " ") (lib.toList (unit.serviceConfig.BindReadOnlyPaths or [ ])))
    );
  serviceExceptions = [
    "allowRoot"
    "allowUnsafeCapabilities"
    "allowPrivilegedCommands"
    "allowHostSockets"
  ];
  manifest = pkgs.writeText "vpn-confinement-diagnostics.json" (
    builtins.toJSON {
      namespaces = lib.mapAttrs (
        name: ns:
        let
          iface = ns.wireguard.interface;
          wg = config.networking.wireguard.interfaces.${iface} or { };
          pinning = ns.wireguard.endpointPinning;
          hostLink = ns.derived.hostLink;
          services = members name config.systemd.services;
        in
        {
          interface = iface;
          # Kernel link kind; nixpkgs also supports amneziawg interfaces.
          interfaceKind = wg.type or "wireguard";
          # Null when the host link is off.
          hostLinkInterface = hostLink.nsInterface;
          inherit (ns) securityProfile servicePolicy;
          dns = ns.dns.mode;
          ipv6 = ns.ipv6.mode;
          host = {
            inherit (hostLink) hostAddressIPv4 nsAddressIPv4;
            interface = hostLink.hostInterface;
            # Host-namespace table that drops forwarded traffic on the host link.
            forwardTable = if hostLink.enable then vpnLib.hostLinkTableName name else null;
          };
          hostPorts = lib.unique ns.publishToHost.tcp;
          hostConnections = lib.unique (ns.connectToHost.tcp or [ ]);
          # The rulesets the module loads; the doctor compares live tables with them.
          tables = {
            namespace = "${(policies.namespace name ns).file}";
            endpoint = if pinning.enable then "${(policies.endpoint name ns wg).file}" else null;
            hostLink = if hostLink.enable then "${policies.hostLink name ns}" else null;
          };
          endpointTable = vpnLib.endpointTableName name;
          socketNamespace = ns.wireguard.socketNamespace;
          # Paths only: the doctor checks owner and mode and never opens them.
          keyFiles = builtins.filter (path: path != null) (
            [ (wg.privateKeyFile or null) ] ++ map (peer: peer.presharedKeyFile or null) (wg.peers or [ ])
          );
          inherit (ns.wireguard) allowInsecureKeyMaterial;
          peers = map (peer: {
            keyHash = builtins.hashString "sha256" peer.publicKey;
            inherit (peer) allowedIPs;
          }) (wg.peers or [ ]);
          services = lib.mapAttrs (_: resolvConfSource) services;
          sockets = lib.attrNames (members name config.systemd.sockets);
          # Other sockets that listen in the namespace, such as connectToHost.
          helperSockets = lib.attrNames (
            lib.filterAttrs (
              _: unit: !unit.vpn.enable && unit.socketConfig.NetworkNamespacePath or null == "/run/netns/${name}"
            ) config.systemd.sockets
          );
          # Acknowledged weaker paths; evaluation no longer warns about them.
          exceptions =
            lib.optional ns.wireguard.allowInsecureKeyMaterial "wireguard.allowInsecureKeyMaterial"
            ++ lib.optional ns.wireguard.allowHostnameEndpoints "wireguard.allowHostnameEndpoints"
            ++ lib.optional (ns.dns.mode == "compat") ''dns.mode = "compat"''
            ++ lib.optional ns.dns.allowHostResolverIPC "dns.allowHostResolverIPC"
            ++ lib.concatLists (
              lib.mapAttrsToList (
                service: unit:
                map (option: "${service}: vpn.${option}") (
                  builtins.filter (option: unit.vpn.${option} or false) serviceExceptions
                )
              ) services
            );
        }
      ) namespaces;
    }
  );
  doctor =
    pkgs.writers.writePython3Bin "vpn-confinement-doctor"
      {
        # Substituted store paths exceed 79 columns; keep all other lint checks.
        flakeIgnore = [
          "E501"
          "W503"
        ];
      }
      (
        pkgs.replaceVarsWith {
          name = "vpn-confinement-doctor.py";
          src = ./doctor.py;
          replacements = {
            manifest = toString manifest;
            ip = lib.getExe' pkgs.iproute2 "ip";
            nft = lib.getExe' pkgs.nftables "nft";
            wg = lib.getExe' pkgs.wireguard-tools "wg";
            systemctl = lib.getExe' pkgs.systemd "systemctl";
            cat = lib.getExe' pkgs.coreutils "cat";
            unshare = lib.getExe' pkgs.util-linux "unshare";
            sh = pkgs.runtimeShell;
          };
        }
      );

in
{
  config = lib.mkIf cfg.enable { environment.systemPackages = [ doctor ]; };
}
