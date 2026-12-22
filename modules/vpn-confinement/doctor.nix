{
  config,
  lib,
  pkgs,
  ...
}:
let
  cfg = config.services.vpnConfinement;
  audit = import ./service-audit.nix { inherit lib; };
  policies = import ./nftables.nix { inherit lib pkgs; };
  vpnLib = import ./lib.nix { inherit lib; };
  namespaces = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;
  members =
    name: units: lib.filterAttrs (_: unit: unit.vpn.enable && unit.vpn.namespace == name) units;
  # The doctor verifies /etc/resolv.conf only where the module bound a generated file there.
  bindsResolvConf =
    unit:
    lib.any (path: builtins.match "-?[^: ]+:/etc/resolv[.]conf(:[^ ]*)?" path != null) (
      lib.concatMap (lib.splitString " ") (lib.toList (unit.serviceConfig.BindReadOnlyPaths or [ ]))
    );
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
          mtu = wg.mtu or null;
          # Null when the host link is off.
          hostLinkInterface = hostLink.nsInterface;
          inherit (ns) securityProfile servicePolicy;
          namespaceWarnings =
            lib.optionals ns.wireguard.allowInsecureKeyMaterial [ "insecure key material exception enabled" ]
            ++ lib.optionals ns.wireguard.allowHostnameEndpoints [ "host-side endpoint DNS exception enabled" ];
          dns = { inherit (ns.dns) mode servers allowHostResolverIPC; };
          ipv6 = ns.ipv6.mode;
          egress = ns.egress.mode;
          host = {
            inherit (hostLink) subnetIPv4 hostAddressIPv4 nsAddressIPv4;
            interface = hostLink.hostInterface;
            # Host-namespace table that drops forwarded traffic on the host link.
            forwardTable = if hostLink.enable then vpnLib.hostLinkTableName name else null;
          };
          hostPorts = lib.unique ns.publishToHost.tcp;
          endpointPinning = pinning.enable;
          endpointTable = (policies.endpoint name ns wg).table;
          # The WireGuard fwmark the pinning rules match; null when pinning is off.
          fwMark = if pinning.enable then pinning.fwMark else null;
          socketNamespace = ns.wireguard.socketNamespace;
          policySnapshot = (policies.namespace name ns).snapshot;
          endpointSnapshot = (policies.endpoint name ns wg).snapshot;
          peers = map (peer: {
            keyHash = builtins.hashString "sha256" peer.publicKey;
            inherit (peer) allowedIPs;
          }) (wg.peers or [ ]);
          services = lib.attrNames services;
          resolverServices = lib.attrNames (lib.filterAttrs (_: bindsResolvConf) services);
          serviceWarnings = lib.mapAttrs (
            serviceName: unit:
            let
              sockets = audit.unconfinedSockets config.systemd.services config.systemd.sockets serviceName;
            in
            lib.optionals (audit.unsafeCapabilities unit.serviceConfig) [
              "unsafe or noncanonical capabilities configured"
            ]
            ++ audit.commandWarnings unit.serviceConfig
            ++ lib.optionals (sockets != [ ]) [
              "host or unverified sockets: ${lib.concatStringsSep ", " sockets}"
            ]
            ++ lib.optionals unit.vpn.allowRoot [ "root exception enabled" ]
            ++ lib.optionals unit.vpn.allowUnsafeCapabilities [ "unsafe capability exception enabled" ]
            ++ lib.optionals unit.vpn.allowPrivilegedCommands [ "privileged command exception enabled" ]
            ++ lib.optionals unit.vpn.allowHostSockets [ "host socket exception enabled" ]
          ) services;
          sockets = lib.attrNames (members name config.systemd.sockets);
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
          };
        }
      );

in
{
  config = lib.mkIf cfg.enable { environment.systemPackages = [ doctor ]; };
}
