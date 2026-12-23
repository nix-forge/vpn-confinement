{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vpnConfinement;
  names = import ./names.nix { inherit lib; };
  rulesets = import ./nftables.nix { inherit lib pkgs; };
  sandbox = import ./sandbox.nix {
    inherit lib pkgs;
    systemd = config.systemd.package;
  };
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
        inherit (ns.derived) hostLink;
        inherit (ns.wireguard) configFile;
        # Null in the manifest means that the namespace does not have it.
        when = condition: value: if condition then value else null;
        services = members name config.systemd.services;
      in
      {
        interface = iface;
        # Kernel link kind; nixpkgs also supports amneziawg interfaces.
        interfaceKind = wg.type or "wireguard";
        inherit (ns) securityProfile servicePolicy;
        dns = ns.dns.mode;
        ipv6 = ns.ipv6.mode;
        units = {
          netns = names.netnsUnit name;
          wireguard = names.wireguardUnit ns;
          configFile = when (configFile != null) (names.configFileUnit name);
          endpointPinning = when pinning.enable (names.endpointPinningUnit name);
          endpointResolver = when (configFile != null) (names.endpointResolverUnit name);
          portForwarding = when ns.portForwarding.enable (names.portForwardingUnit name);
        };
        hostLink = when hostLink.enable {
          inherit (hostLink)
            hostInterface
            nsInterface
            hostAddressIPv4
            nsAddressIPv4
            ;
        };
        publishedPorts =
          let
            # Over the host link, at the port that the service listens on.
            direct =
              protocol:
              map (port: {
                to = "host";
                inherit protocol port;
                hostPort = null;
                socket = null;
              }) (lib.unique ns.publishToHost.${protocol});
            # Through a socket unit on the host.
            proxied =
              to:
              map (entry: {
                inherit to;
                protocol = "tcp";
                inherit (entry) port hostPort;
                socket = names.proxyUnit "publish-${to}" name entry.hostPort;
              });
          in
          direct "tcp"
          ++ direct "udp"
          ++ proxied "localhost" (lib.unique ns.publishToLocalhost.tcp)
          ++ proxied "lan" (lib.unique ns.publishToLan.tcp);
        # The set of the namespace table that holds the forwarded port. Its
        # content changes, so the doctor compares the table without it.
        forwardedPortsSet = when ns.portForwarding.enable names.forwardedPortsSet;
        # The peers are then in the provider's file, not listed here.
        inherit configFile;
        # Each table with the ruleset file the module loads into it; the doctor
        # compares the live tables with them.
        tables = {
          namespace = rulesets.namespace name ns;
          endpointPinning = when pinning.enable (rulesets.endpointPinning name ns wg);
          hostLink = when hostLink.enable (rulesets.hostLink name ns);
        };
        # The namespace that sends the encrypted traffic; null is the host's.
        socketNamespace = names.socketNamespace ns;
        # Paths only: the doctor checks owner and mode and never opens them.
        keyFiles = lib.remove null (
          [ (wg.privateKeyFile or null) ] ++ map (peer: peer.presharedKeyFile or null) (wg.peers or [ ])
        );
        inherit (ns.wireguard) allowInsecureKeyMaterial;
        peers = map (peer: {
          keyHash = builtins.hashString "sha256" peer.publicKey;
          inherit (peer) allowedIPs;
        }) (wg.peers or [ ]);
        services = lib.attrNames services;
        # The units of containers; their main process is Podman's monitor.
        containers = lib.mapAttrsToList (_: container: container.serviceName) (
          members name config.virtualisation.oci-containers.containers
        );
        # Every confined service must see this file as /etc/resolv.conf.
        resolvConf = sandbox.resolvConf name ns;
        sockets = lib.attrNames (members name config.systemd.sockets);
        # Other sockets that listen in the namespace, such as connectToHost.
        helperSockets = lib.attrNames (
          lib.filterAttrs (
            _: unit: !unit.vpn.enable && unit.socketConfig.NetworkNamespacePath or null == names.netnsPath name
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
          ++ map (
            entry:
            "connectToLan.tcp ${toString entry.localPort}: reaches ${entry.address} port ${toString entry.port}, outside the tunnel and egress policy"
          ) (lib.unique ns.connectToLan.tcp)
          ++ lib.concatLists (
            lib.mapAttrsToList (
              service: unit:
              map (option: "${service}: vpn.${option}") (
                builtins.filter (option: unit.vpn.${option}) (lib.attrNames audit.exceptionFlags)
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
