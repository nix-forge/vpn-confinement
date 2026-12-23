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
  names = import ./names.nix { inherit lib; };
  confinedSandbox = import ./sandbox.nix {
    inherit lib pkgs;
    systemd = config.systemd.package;
  };
  vpnTypes = import ./types.nix { inherit lib; };
  audit = import ./service-audit.nix { inherit lib; };
  services = lib.attrValues config.systemd.services;
  inherit (config.systemd) targets;
  users = lib.attrValues config.users.users;

  # Options and dependencies shared by services and sockets.
  attachment =
    kind:
    { config, ... }:
    let
      name = config.vpn.namespace;
      ns = cfg.namespaces.${toString name} or null;
      wireguard = names.wireguardUnit ns;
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
          after = [ "${names.netnsUnit name}.service" ];
          bindsTo = [ "${names.netnsUnit name}.service" ];
        }
        (mkIf (ns != null) {
          after = [ "${wireguard}.service" ];
          bindsTo = [ "${wireguard}.service" ];
        })
        # Not before the peers and their routes are set. Sockets must not wait
        # for them (see below).
        (mkIf (ns != null && kind == "service") { after = names.tunnelReady targets ns; })
      ]);
    };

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
      shared = confinedSandbox.mounts name ns;
      sandbox = shared // {
        # No "-": a missing path fails the start instead of hiding it.
        BindReadOnlyPaths = shared.BindReadOnlyPaths ++ config.vpn.hostRuntimePaths;
      };
      active = cfg.enable && config.vpn.enable && name != null;
      # Raw definitions: reading a merged serviceConfig here would recurse.
      defined =
        key:
        map (definition: definition.${key}.content or definition.${key}) (
          builtins.filter (definition: definition ? ${key}) options.serviceConfig.definitions
        );
      dynamic = builtins.any audit.boolean (defined "DynamicUser");
      implicitUser = audit.unitUser config.name;
      # Only DynamicUser without User gets a UID no host process shares,
      # unless a static account or another unit uses the same name.
      uniqueUid =
        dynamic
        && builtins.all (user: user == null || user == "") (defined "User")
        && !builtins.any (account: account.name == implicitUser) users
        && !builtins.any (
          unit: unit.name != config.name && lib.elem implicitUser unit.vpn.accountNames
        ) services;
      bindTcp =
        ns.publishToHost.tcp
        ++ map (entry: entry.port) (ns.publishToLocalhost.tcp ++ ns.publishToLan.tcp)
        ++ ns.ingress.fromTunnel.tcp;
      bindUdp = ns.publishToHost.udp ++ ns.ingress.fromTunnel.udp;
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
        hostRuntimePaths = mkOption {
          type = types.listOf vpnTypes.runtimePath;
          default = [ ];
          example = [ "/run/postgresql" ];
          description = ''
            Host paths under /run to bind read-only into the service's
            otherwise empty /run, such as a database socket directory or a
            secret. Unix sockets in them stay connectable, and whatever
            listens there acts outside the namespace: list only what the
            service needs. Host resolver, service manager, container engine
            and network manager paths are rejected. Prefer a directory to a
            socket file. The bind keeps the directory the host had at start,
            so a daemon that recreates it on restart (a RuntimeDirectory, as
            PostgreSQL, MySQL and Redis use) leaves the service on the old,
            empty one; a missing path fails the start. Order the service
            after the unit that provides the path, with bindsTo or partOf, so
            it starts after and restarts with it.
          '';
        };
        restrictBind = mkOption {
          type = types.bool;
          default = false;
          description = ''
            Allow listeners only on ports in publishToHost, publishToLocalhost,
            publishToLan and ingress.fromTunnel.
          '';
        };
        forwardedPortVariable = mkOption {
          type = types.nullOr vpnTypes.environmentVariable;
          default = null;
          example = "QBT_TORRENTING_PORT";
          description = ''
            Environment variable that gives this service the port from the
            namespace's portForwarding. The service waits up to 20 seconds for
            the first port, starts without the variable if there is none, and
            restarts when the port changes.
          '';
        };
        # Deprecated; assertions/unit.nix warns about it.
        extraAddressFamilies = mkOption {
          type = types.listOf vpnTypes.addressFamily;
          default = [ ];
          visible = false;
          description = "Deprecated: serviceConfig.RestrictAddressFamilies merges with the module's list.";
        };
        accountNames = mkOption {
          type = types.listOf types.str;
          internal = true;
          readOnly = true;
          description = "Account names this unit may run as, read from its definitions: each User and, with DynamicUser, the unit-derived name.";
        };
        sandbox = mkOption {
          type = types.attrsOf (types.listOf types.str);
          internal = true;
          readOnly = true;
          description = "Sandbox entries the module adds to serviceConfig. Validated namespaces require them in the final value.";
        };
        # Renamed; assertions/unit.nix warns about it.
        allowRootInHighAssurance = mkOption {
          type = types.bool;
          default = false;
          visible = false;
          description = "Renamed to vpn.allowRoot.";
        };
      }
      // lib.mapAttrs (_: exception) audit.exceptionFlags;

      config = mkMerge [
        {
          vpn.sandbox = if active && ns != null then sandbox else { };
          vpn.accountNames =
            builtins.filter (user: builtins.isString user && user != "") (defined "User")
            ++ optionals dynamic [ implicitUser ];
        }
        (mkIf active (mkMerge [
          {
            vpn.allowRoot = mkIf config.vpn.allowRootInHighAssurance true;
            serviceConfig = baseline // {
              NetworkNamespacePath = mkDefault (names.netnsPath name);
              # Hides host processes of the same user, whose /proc/<pid>/root
              # and /proc/<pid>/net bypass the sandbox and the namespace. The
              # main process becomes PID 1 and ignores signals it has no
              # handler for, so a stop may wait for TimeoutStopSec. Unneeded
              # for a unique UID; Type=forking daemons die with their PID 1.
              # assertions/unit.nix checks the result against every other unit.
              PrivatePIDs = lib.mkOverride 1200 (!uniqueUid && !lib.elem "forking" (defined "Type"));
            };
          }
          (mkIf (ns != null) {
            serviceConfig = sandbox // {
              # Normal priority: a list the service sets itself is merged in, so
              # the audit sees and checks the union.
              RestrictAddressFamilies = lib.unique (
                confinedSandbox.addressFamilies ns ++ config.vpn.extraAddressFamilies
              );
            };
            environment.LD_LIBRARY_PATH = mkDefault confinedSandbox.libraryPath;
          })
          (mkIf (ns != null && config.vpn.restrictBind) {
            serviceConfig = {
              SocketBindDeny = [ "any" ];
              SocketBindAllow =
                map (port: "tcp:${toString port}") (lib.unique bindTcp)
                ++ map (port: "udp:${toString port}") (lib.unique bindUdp);
            };
          })
          (mkIf (config.vpn.forwardedPortVariable != null) {
            wants = [ "${names.portForwardingUnit name}.service" ];
            after = [ "${names.portForwardingUnit name}.service" ];
            # PID 1 reads it on the host, so the private /run does not matter.
            serviceConfig.EnvironmentFile = [ "-${(names.portForwardingOutputs name).environment}" ];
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
      socketConfig.NetworkNamespacePath = mkDefault (names.netnsPath config.vpn.namespace);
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
