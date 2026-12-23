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
  audit = import ./service-audit.nix { inherit lib; };
  namespaces = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;
  members =
    name: units: lib.filterAttrs (_: unit: unit.vpn.enable && unit.vpn.namespace == name) units;
  manifest = pkgs.writers.writeJSON "vpn-confinement-diagnostics.json" {
    tools = {
      cat = lib.getExe' pkgs.coreutils "cat";
      ip = lib.getExe' pkgs.iproute2 "ip";
      nft = lib.getExe pkgs.nftables;
      sh = pkgs.runtimeShell;
      systemctl = lib.getExe' config.systemd.package "systemctl";
      unshare = lib.getExe' pkgs.util-linux "unshare";
      wg = lib.getExe pkgs.wireguard-tools;
    };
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
        publishedPorts = {
          tcp = lib.unique ns.publishToHost.tcp;
          udp = lib.unique ns.publishToHost.udp;
        };
        # Host sockets that forward to the namespace.
        forwards =
          let
            forwards =
              kind:
              map (entry: {
                socket = "vpn-confinement-${kind}@${name}-${toString entry.hostPort}.socket";
                to = kind;
                inherit (entry) hostPort port;
              });
          in
          forwards "localhost" (lib.unique ns.publishToLocalhost.tcp)
          ++ forwards "lan" (lib.unique ns.publishToLan.tcp);
        # The peers are then in the provider's file, not listed here.
        inherit (ns.wireguard) configFile;
        # The rulesets the module loads; the doctor compares live tables with them.
        tables = {
          namespace = "${(policies.namespace name ns).file}";
          endpoint = if pinning.enable then "${(policies.endpoint name ns wg).file}" else null;
          hostLink = if hostLink.enable then "${(policies.hostLink name ns).file}" else null;
        };
        endpointTable = vpnLib.endpointTableName name;
        socketNamespace = ns.wireguard.socketNamespace;
        # Paths only: the doctor checks owner and mode and never opens them.
        keyFiles = lib.remove null (
          [
            ns.wireguard.configFile
            (wg.privateKeyFile or null)
          ]
          ++ map (peer: peer.presharedKeyFile or null) (wg.peers or [ ])
        );
        inherit (ns.wireguard) allowInsecureKeyMaterial;
        peers = map (peer: {
          keyHash = builtins.hashString "sha256" peer.publicKey;
          inherit (peer) allowedIPs;
        }) (wg.peers or [ ]);
        services = lib.attrNames services;
        # Every confined service must see this file as /etc/resolv.conf.
        resolvConf = vpnLib.resolvConf pkgs name ns;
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
          ++ map (
            port:
            "connectToHost.tcp ${toString port}: reaches the host's 127.0.0.1:${toString port}, outside the tunnel and egress policy"
          ) (lib.unique ns.connectToHost.tcp)
          ++ lib.concatLists (
            lib.mapAttrsToList (
              service: unit:
              map (option: "${service}: vpn.${option}") (
                builtins.filter (option: unit.vpn.${option}) audit.exceptionFlags
              )
              ++ map (
                path:
                "${service}: vpn.hostRuntimePaths ${path}: a host path under /run, reachable outside the namespace"
              ) unit.vpn.hostRuntimePaths
            ) services
          );
      }
    ) namespaces;
  };
  package = pkgs.callPackage ../../packages/doctor/package.nix { };
  # The package is the same on every host; only this wrapper names a manifest.
  doctor = pkgs.writeShellScriptBin package.meta.mainProgram ''
    exec ${lib.getExe package} --manifest ${manifest} "$@"
  '';
in
{
  config = lib.mkIf cfg.enable { environment.systemPackages = [ doctor ]; };
}
