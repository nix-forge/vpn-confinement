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
  config' = config;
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
      wireguard = "wireguard-${ns.wireguard.interface}";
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
          after = [ "${wireguard}.service" ];
          bindsTo = [ "${wireguard}.service" ];
        })
        # Peers and their routes are set by separate units that the nixpkgs
        # target collects. Sockets must not wait for them (see below).
        (mkIf (ns != null && kind == "service" && !config'.networking.wireguard.useNetworkd) {
          after = [ "${wireguard}.target" ];
        })
      ]);
    };

  # /run/systemd holds host IPC: the service manager, networkd and its
  # address reports, resolved, hostnamed, machined and more. Confined
  # services get an empty read-only /run/systemd with only these sockets.
  runSystemd = [
    "-/run/systemd/journal/socket"
    "-/run/systemd/journal/stdout"
    "-/run/systemd/journal/dev-log" # target of /dev/log
    "-/run/systemd/notify"
    "-/run/systemd/system" # sd_booted()
    "-/run/systemd/userdb/io.systemd.DynamicUser" # nss-systemd
  ];
  # Known host sockets and state outside /run/systemd. Other host Unix
  # sockets stay reachable; a list cannot be complete.
  hostPaths = [
    # Host network identity: addresses, leases and link state.
    "-/run/NetworkManager"
    "-/var/lib/NetworkManager"
    "-/run/dhcpcd"
    "-/var/lib/dhcpcd"
    "-/run/avahi-daemon"
    "-/run/tailscale"
    # Nix daemon: fetches and builds use the host network.
    "-/nix/var/nix/daemon-socket"
    "-/nix/var/nix/gc-socket"
    "-/nix/var/determinate"
  ];
  # Host resolver IPC outside /run/systemd.
  resolverPaths = [
    "-/run/nscd"
    "-/run/dbus"
    "-/var/run/dbus"
  ];

  # Weaker than mkDefault, so a service module's own defaults win.
  baseline = lib.mapAttrs (_: lib.mkOverride 1200) {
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
    // lib.mapAttrs (_: lib.mkOverride 1200) {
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
      # bind mount on them. The /run/systemd tmpfs keeps the namespace files
      # in place, also where /etc/resolv.conf links into it.
      sandbox = {
        TemporaryFileSystem = [ "/run/systemd:ro" ];
        BindReadOnlyPaths =
          runSystemd
          ++ optionals allowIPC [ "-/run/systemd/resolve/io.systemd.Resolve" ]
          ++ map (target: "${resolvConf}:${target}") [
            "/etc/resolv.conf"
            "/run/systemd/resolve/stub-resolv.conf"
            "/run/systemd/resolve/resolv.conf"
          ]
          ++ [ "${nsswitchConf}:/etc/nsswitch.conf" ];
        InaccessiblePaths = hostPaths ++ optionals (!allowIPC) resolverPaths;
      };
      active = cfg.enable && config.vpn.enable && name != null;
      bindTcp = ns.publishToHost.tcp ++ ns.ingress.fromTunnel.tcp;
      bindUdp = ns.ingress.fromTunnel.udp;
    in
    {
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
            Address families added to RestrictAddressFamilies, together with
            any the service sets itself. AF_PACKET, AF_VSOCK and AF_BLUETOOTH
            are rejected in highAssurance or enforced namespaces because they
            reach outside the namespace firewall. AF_NETLINK is allowed: it is
            scoped to the namespace, and changes need CAP_NET_ADMIN.
          '';
        };
        sandbox = mkOption {
          type = types.attrsOf (types.listOf types.str);
          internal = true;
          readOnly = true;
          description = "Sandbox entries the module adds to serviceConfig. Validated namespaces require them in the final value.";
        };
        allowRoot = exception "Allow this service to run as root. A root process can leave confinement through root-owned host files and IPC.";
        allowUnsafeCapabilities = exception "Allow capabilities other than CAP_NET_BIND_SERVICE, or noncanonical capability syntax, in highAssurance.";
        allowPrivilegedCommands = exception "Acknowledge privileged Exec prefixes (+, !, !!) or unverifiable executable syntax: permits them in highAssurance and silences the balanced warning.";
        allowHostSockets = exception "Allow activation or inherited sockets that are not confined to this namespace in highAssurance.";
        # Renamed; assertions.nix warns about it.
        allowRootInHighAssurance = mkOption {
          type = types.bool;
          default = false;
          visible = false;
          description = "Renamed to vpn.allowRoot.";
        };
      };

      config = mkMerge [
        { vpn.sandbox = if active && ns != null then sandbox else { }; }
        (mkIf active (mkMerge [
          {
            vpn.allowRoot = mkIf config.vpn.allowRootInHighAssurance true;
            serviceConfig = baseline // {
              NetworkNamespacePath = mkDefault "/run/netns/${name}";
            };
          }
          (mkIf (ns != null) {
            serviceConfig = sandbox // {
              # Normal priority: a list the service sets itself is merged in, so
              # the audit sees and checks the union.
              RestrictAddressFamilies = lib.unique (
                [
                  "AF_UNIX"
                  "AF_INET"
                ]
                ++ optionals (ns.ipv6.mode == "tunnel") [ "AF_INET6" ]
                ++ config.vpn.extraAddressFamilies
              );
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
        ]))
      ];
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
