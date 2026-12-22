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
  audit = import ./service-audit.nix { inherit lib; };
  users = lib.attrValues config.users.users;
  nssSystemd = vpnLib.nssSystemd pkgs config.systemd.package;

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
        (mkIf (ns != null && kind == "service") { after = [ "${wireguard}.target" ]; })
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
    # Login users' managers and session buses: systemd-run --user starts
    # commands outside the namespace.
    "-/run/user"
    # Container and VM managers start workloads with the host network.
    "-/run/docker.sock"
    "-/run/docker"
    "-/run/podman"
    "-/run/libvirt"
    "-/run/containerd"
    "-/run/incus"
    "-/var/lib/incus/unix.socket"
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
    { config, options, ... }:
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
      # Raw definitions: reading the merged serviceConfig here would recurse.
      defined =
        key:
        map (definition: definition.${key}.content or definition.${key}) (
          builtins.filter (definition: definition ? ${key}) options.serviceConfig.definitions
        );
      # DynamicUser without User gets a UID no host process shares, unless a
      # static account has the unit-derived name.
      implicitUser = builtins.head (lib.splitString "@" (lib.removeSuffix ".service" config.name));
      uniqueUid =
        builtins.any audit.boolean (defined "DynamicUser")
        && builtins.all (user: user == null || user == "") (defined "User")
        && !builtins.any (account: account.name == implicitUser) users;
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
        # Deprecated; assertions.nix warns about it.
        extraAddressFamilies = mkOption {
          type = types.listOf vpnTypes.addressFamily;
          default = [ ];
          visible = false;
          description = "Deprecated: serviceConfig.RestrictAddressFamilies merges with the module's list.";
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
              # Hides host processes of the same user, whose /proc/<pid>/root
              # and /proc/<pid>/net bypass the sandbox and the namespace. The
              # main process becomes PID 1 and ignores signals it has no
              # handler for, so a stop may wait for TimeoutStopSec. Unneeded
              # for a unique UID; Type=forking daemons die with their PID 1.
              PrivatePIDs = lib.mkOverride 1200 (!uniqueUid && !lib.elem "forking" (defined "Type"));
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
