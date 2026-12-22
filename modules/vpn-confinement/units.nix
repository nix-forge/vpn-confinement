# Per-unit vpn options: attach services and sockets to a namespace.
{
  lib,
  config,
  pkgs,
  ...
}:
let
  inherit (lib)
    literalExpression
    mkDefault
    mkEnableOption
    mkIf
    mkMerge
    mkOption
    optionals
    types
    ;
  cfg = config.services.vpnConfinement;
  vpnLib = import ./lib.nix { inherit lib; };
  vpnTypes = import ./types.nix { inherit lib; };
  # NixOS loads NSS modules only through nscd, which confined services cannot
  # reach. Loading nss-systemd in-process keeps DynamicUser and userdb names
  # resolvable through the userdb socket without host DNS.
  nssSystemd = pkgs.runCommand "vpn-confinement-nss-systemd" { } ''
    mkdir -p $out/lib
    ln -s ${config.systemd.package}/lib/libnss_systemd.so.2 $out/lib/
  '';

  # Options and dependencies shared by services and sockets.
  attachment =
    kind:
    { config, ... }:
    let
      name = config.vpn.namespace;
      ns = cfg.namespaces.${toString name} or null;
      wireguard = "wireguard-${ns.wireguard.interface}.service";
    in
    {
      options.vpn = {
        enable = mkEnableOption "running this ${kind} in a VPN confinement namespace";
        namespace = mkOption {
          type = types.nullOr vpnTypes.namespaceName;
          default = cfg.defaultNamespace;
          defaultText = literalExpression "config.services.vpnConfinement.defaultNamespace";
          description = "Confinement namespace of this ${kind}.";
        };
      };
      config = mkIf (cfg.enable && config.vpn.enable && name != null) (mkMerge [
        {
          after = [ "vpn-confinement-netns@${name}.service" ];
          bindsTo = [ "vpn-confinement-netns@${name}.service" ];
        }
        (mkIf (ns != null) {
          after = [ wireguard ];
          bindsTo = [ wireguard ];
          partOf = [ wireguard ];
        })
      ]);
    };

  # Host IPC and network state that a confined process must not reach.
  hostPaths = [
    # Service manager: root could start unconfined units.
    "-/run/systemd/private"
    "-/run/systemd/io.systemd.Manager"
    # Host network identity: addresses, leases and link state.
    "-/run/systemd/netif"
    "-/run/systemd/io.systemd.Network"
    "-/run/NetworkManager"
    "-/var/lib/NetworkManager"
    "-/run/dhcpcd"
    "-/var/lib/dhcpcd"
  ];
  # Host resolver IPC. systemd-resolved is hidden by a read-only tmpfs over
  # its runtime directory instead (see below).
  resolverPaths = [
    "-/run/nscd"
    "-/run/dbus/system_bus_socket"
    "-/var/run/dbus/system_bus_socket"
  ];

  baseline = lib.mapAttrs (_: mkDefault) {
    NoNewPrivileges = true;
    PrivateTmp = true;
    ProtectSystem = "full";
    ProtectHome = "read-only";
    ProtectControlGroups = true;
    ProtectProc = "invisible";
    RestrictSUIDSGID = true;
    LockPersonality = true;
    CapabilityBoundingSet = "";
    AmbientCapabilities = [ ];
    UMask = "0027";
  };

  strict =
    lib.mapAttrs (_: lib.mkOverride 900) {
      ProtectSystem = "strict";
      ProtectHome = true;
    }
    // lib.mapAttrs (_: mkDefault) {
      PrivateDevices = true;
      ProtectKernelModules = true;
      ProtectKernelTunables = true;
      ProtectKernelLogs = true;
      RestrictNamespaces = true;
      ProtectClock = true;
      ProtectHostname = true;
      RestrictRealtime = true;
      MemoryDenyWriteExecute = true;
      SystemCallArchitectures = "native";
      SystemCallFilter = [
        "@system-service"
        "~@mount"
      ];
      SystemCallErrorNumber = "EPERM";
    };

  exception =
    description:
    mkOption {
      type = types.bool;
      default = false;
      description = "${description} Rejected when the namespace sets servicePolicy = \"enforced\".";
    };

  service =
    { config, ... }:
    let
      name = config.vpn.namespace;
      ns = cfg.namespaces.${toString name} or null;
      allowIPC = ns.dns.allowHostResolverIPC;
      resolvConf = pkgs.writeText "vpn-confinement-${name}.resolv.conf" (vpnLib.renderResolvConf ns.dns);
      nsswitchConf = pkgs.writeText "vpn-confinement-nsswitch.conf" vpnLib.nsswitchConf;
      # systemd-resolved replaces its files by rename, which would detach a
      # bind mount on them. A private tmpfs keeps the namespace files in
      # place and hides the resolved IPC sockets.
      resolvTargets = [
        "/etc/resolv.conf"
      ]
      ++ optionals (!allowIPC) [
        "/run/systemd/resolve/stub-resolv.conf"
        "/run/systemd/resolve/resolv.conf"
      ];
      bindTcp = ns.publishToHost.tcp ++ ns.ingress.fromTunnel.tcp;
      bindUdp = ns.ingress.fromTunnel.udp;
    in
    {
      imports = [
        (lib.mkRenamedOptionModule [ "vpn" "allowRootInHighAssurance" ] [ "vpn" "allowRoot" ])
      ];

      options.vpn = {
        hardeningProfile = mkOption {
          type = types.enum [
            "baseline"
            "strict"
          ];
          default = if ns != null && ns.securityProfile == "highAssurance" then "strict" else "baseline";
          defaultText = lib.literalMD ''`"strict"` in highAssurance namespaces, otherwise `"baseline"`'';
          description = "Service sandboxing preset applied on top of confinement.";
        };
        restrictBind = mkOption {
          type = types.bool;
          default = false;
          description = "Allow listeners only on the namespace's declared ingress ports.";
        };
        extraAddressFamilies = mkOption {
          type = types.listOf vpnTypes.addressFamily;
          default = [ ];
          description = ''
            Address families added to RestrictAddressFamilies. AF_NETLINK,
            AF_PACKET, AF_VSOCK and AF_BLUETOOTH are rejected in highAssurance
            or enforced namespaces because they reach outside the namespace
            firewall.
          '';
        };
        allowRoot = exception "Allow this service to run as root. A root process can leave confinement through root-owned host files and IPC.";
        allowUnsafeCapabilities = exception "Allow CAP_NET_ADMIN, CAP_SYS_ADMIN, CAP_NET_RAW or noncanonical capability syntax in highAssurance.";
        allowPrivilegedCommands = exception "Allow privileged Exec prefixes or unverifiable executable syntax in highAssurance.";
        allowHostSockets = exception "Allow activation or inherited sockets that are not confined to this namespace in highAssurance.";
      };

      config = mkIf (cfg.enable && config.vpn.enable && name != null) (mkMerge [
        {
          serviceConfig = baseline // {
            NetworkNamespacePath = mkDefault "/run/netns/${name}";
          };
        }
        (mkIf (ns != null) {
          serviceConfig = {
            RestrictAddressFamilies = mkDefault (
              lib.unique (
                [
                  "AF_UNIX"
                  "AF_INET"
                ]
                ++ optionals (ns.ipv6.mode == "tunnel") [ "AF_INET6" ]
                ++ config.vpn.extraAddressFamilies
              )
            );
            InaccessiblePaths = hostPaths ++ optionals (!allowIPC) resolverPaths;
            TemporaryFileSystem = optionals (!allowIPC) [ "/run/systemd/resolve:ro" ];
            BindReadOnlyPaths = map (target: "${resolvConf}:${target}") resolvTargets ++ [
              "${nsswitchConf}:/etc/nsswitch.conf"
            ];
          };
          environment.LD_LIBRARY_PATH = mkDefault "${nssSystemd}/lib";
        })
        (mkIf (ns != null && config.vpn.restrictBind) {
          serviceConfig = {
            SocketBindDeny = [ "any" ];
            SocketBindAllow =
              map (port: "tcp:${toString port}") (lib.unique bindTcp)
              ++ map (port: "udp:${toString port}") (lib.unique bindUdp);
          };
        })
        (mkIf (config.vpn.hardeningProfile == "strict") { serviceConfig = strict; })
      ]);
    };

  socket = { config, ... }: {
    config = mkIf (cfg.enable && config.vpn.enable && config.vpn.namespace != null) {
      # Namespace preparation is a service ordered after basic.target. The
      # socket must not hold sockets.target (and basic.target) waiting for it.
      unitConfig.DefaultDependencies = false;
      before = [ "shutdown.target" ];
      conflicts = [ "shutdown.target" ];
      socketConfig.NetworkNamespacePath = mkDefault "/run/netns/${config.vpn.namespace}";
    };
  };
in
{
  options.systemd.services = mkOption {
    type = types.attrsOf (
      types.submodule {
        imports = [
          (attachment "service")
          service
        ];
      }
    );
  };
  options.systemd.sockets = mkOption {
    type = types.attrsOf (
      types.submodule {
        imports = [
          (attachment "socket")
          socket
        ];
      }
    );
  };
}
