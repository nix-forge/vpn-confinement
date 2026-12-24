# Rejection and acceptance table. Each attribute is one NixOS evaluation
# (a batch); see default.nix for the matching rules.
#
# A case is { anchor, module, expect ? [ ], warn ? [ ], noWarn ? [ ] }.
# expect lists one key phrase per failed assertion the case must cause; an
# empty list means the case is accepted. Option types are tested in pure.nix.
{
  pkgs,
  lib,
  names,
  mkNamespace,
  mkService,
}:
let
  inherit (lib) imap0 listToAttrs nameValuePair;
  bin = name: "${pkgs.coreutils}/bin/${name}";

  # Cases about services: each service is named after its case.
  services = lib.mapAttrs (
    name: case:
    {
      anchor = "systemd.services.${name}";
      module = lib.recursiveUpdate (mkService name (case.service or { })) (case.extra or { });
    }
    // removeAttrs case [
      "service"
      "extra"
    ]
  );

  # Cases about namespaces: each has its own namespace and interface.
  namespaces = lib.mapAttrs (
    name: case:
    {
      anchor = "services.wyrmhole.namespaces.${name}";
      module = mkNamespace {
        inherit name;
        # Interface names are limited to 15 characters.
        interface = case.interface or "wg-${builtins.substring 0 8 (builtins.hashString "sha256" name)}";
        ns = case.ns or { };
        wg = case.wg or { };
      };
    }
    // removeAttrs case [
      "ns"
      "wg"
      "interface"
    ]
  );

  # One case per value: prefix0, prefix1, ...
  family =
    prefix: values: f:
    listToAttrs (imap0 (i: value: nameValuePair "${prefix}${toString i}" (f value)) values);

  hostSocket.listenStreams = [ "127.0.0.1:18080" ];

  # A uid-0 account under another name, for root detection by uid.
  rootAliases = {
    users.enforceIdUniqueness = false;
    users.users = {
      root-alias = {
        uid = 0;
        group = "root";
        isSystemUser = true;
      };
      renamed-root = {
        name = "effective-root";
        uid = 0;
        group = "root";
        isSystemUser = true;
      };
    };
  };

  # A login user, a system user that an unconfined unit shares, and a
  # system user with a fixed uid.
  accounts = {
    users.users = {
      alice.isNormalUser = true;
      media = {
        isSystemUser = true;
        group = "media";
      };
      fixed = {
        isSystemUser = true;
        group = "media";
        uid = 400;
      };
    };
    users.groups.media = { };
    systemd.services.media-host.serviceConfig = {
      User = "media";
      ExecStart = bin "true";
    };
  };
  static = User: {
    DynamicUser = false;
    inherit User;
  };
  # An unconfined unit with a dynamic account, named User if not null.
  dynamicAs = User: {
    serviceConfig = {
      DynamicUser = true;
      ExecStart = bin "true";
    }
    // lib.optionalAttrs (User != null) { inherit User; };
  };

  # Cases shared by every profile that validates services.
  serviceValidation =
    services {
      root-user = {
        service.serviceConfig.User = "root";
        expect = [ "non-root" ];
      };
      renamed-root-user = {
        service.serviceConfig.User = "effective-root";
        expect = [ "non-root" ];
      };
      # DynamicUser reuses an existing account named after the unit.
      root = {
        expect = [ "non-root" ];
      };
      "spec-u@root" = {
        service.serviceConfig.User = "%U";
        expect = [ "literal User" ];
      };
      permissions-start-only = {
        service.serviceConfig.PermissionsStartOnly = true;
        expect = [ "PermissionsStartOnly" ];
      };
      reload-post = {
        service.serviceConfig.ExecReloadPost = "+${bin "true"}";
        expect = [ "ExecReloadPost" ];
      };
      host-activation = {
        extra.systemd.sockets.host-activation = hostSocket;
        expect = [ "reaches host sockets" ];
      };
      inherited-socket = {
        service.serviceConfig.Sockets = [ "other-host.socket" ];
        extra.systemd.sockets.other-host = hostSocket;
        expect = [ "reaches host sockets" ];
      };
      unresolved-socket = {
        service.serviceConfig.Sockets = "unresolved.socket";
        expect = [ "reaches host sockets" ];
      };
      targeted-socket = {
        extra.systemd.sockets.targets-other = hostSocket // {
          socketConfig.Service = "targeted-socket.service";
        };
        expect = [ "reaches host sockets" ];
      };
      string-accept-socket = {
        extra.systemd.sockets.string-accept-socket = hostSocket // {
          socketConfig.Accept = "no";
        };
        expect = [ "reaches host sockets" ];
      };
      "template@" = {
        extra.systemd.sockets.template = hostSocket // {
          socketConfig.Accept = true;
        };
        expect = [ "reaches host sockets" ];
      };
      confined-activation = {
        extra.systemd.sockets.confined-activation = hostSocket // {
          vpn = {
            enable = true;
            namespace = "vpnapps";
          };
        };
      };
      unrelated-sockets = {
        extra.systemd.sockets = {
          disabled-unrelated = hostSocket // {
            enable = false;
          };
          unrelated-accept = hostSocket // {
            socketConfig.Accept = "yes";
          };
        };
      };
      ordinary-arguments = {
        service.serviceConfig.ExecStart = "-/bin/echo '+hello' '!hello'";
      };
    }
    // services {
      unverified = {
        service.serviceConfig.ExecStart = "\"relative-executable\"";
        expect = [ "cannot verify" ];
      };
      login-user = {
        service.serviceConfig = static "alice";
        expect = [ "runs as login user alice" ];
      };
      # PrivatePIDs (on by default for a static user) hides the other units.
      shared-user.service.serviceConfig = static "media";
      shared-user-visible = {
        service.serviceConfig = static "media" // {
          PrivatePIDs = false;
        };
        expect = [ "shares the account media with units outside the namespace (media-host)" ];
      };
      # DynamicUser shares its account with User = <unit name> and with
      # other instances of a template.
      shared-dynamic = {
        service.serviceConfig.PrivatePIDs = false;
        extra.systemd.services.shared-dynamic-backup = dynamicAs "shared-dynamic";
        expect = [
          "shares the account shared-dynamic with units outside the namespace (shared-dynamic-backup)"
        ];
      };
      "shared-template@vpn" = {
        service.serviceConfig.PrivatePIDs = false;
        extra.systemd.services."shared-template@host" = dynamicAs null;
        expect = [ "(shared-template@host)" ];
      };
      pam = {
        service.serviceConfig.PAMName = "login";
        expect = [ "sets PAMName" ];
      };
      # The account checks look accounts up by name.
      numeric-user = {
        service.serviceConfig = static "1000";
        expect = [ "numeric User 1000" ];
      };
      # A unique DynamicUser runs without PrivatePIDs; only hidepid then
      # hides the host's processes.
      protect-proc = {
        service.serviceConfig.ProtectProc = "default";
        expect = [ "ProtectProc = \"default\"" ];
      };
      protect-proc-ptraceable.service.serviceConfig.ProtectProc = "ptraceable";
      protect-proc-private-pids.service.serviceConfig = {
        ProtectProc = "default";
        PrivatePIDs = true;
      };
      groups = {
        service.serviceConfig.SupplementaryGroups = [ "docker" ];
        expect = [ "privileged groups docker" ];
      };
      # PID 1 opens or binds these outside the sandbox.
      open-file = {
        service.serviceConfig.OpenFile = "/run/nscd/socket:nscd";
        expect = [ "OpenFile=/run/nscd/socket:nscd" ];
      };
      rebind = {
        service.serviceConfig.BindReadOnlyPaths = [
          "/run/dbus/system_bus_socket"
          "/var/run/nscd/socket:/srv/nscd"
        ];
        expect = [
          "BindReadOnlyPaths=/run/dbus/system_bus_socket, BindReadOnlyPaths=/var/run/nscd/socket:/srv/nscd"
        ];
      };
      # systemd removes quotes and decodes escapes; the check does not.
      quoted-bind = {
        service.serviceConfig.BindReadOnlyPaths = [ "\"/run/dbus/system_bus_socket\":/srv/bus" ];
        expect = [ "BindReadOnlyPaths=\"/run/dbus/system_bus_socket\":/srv/bus" ];
      };
      # Under another root the sandbox's masks name other paths.
      root-directory = {
        service.serviceConfig.RootDirectory = "/run/root-directory";
        expect = [ "RootDirectory=/run/root-directory" ];
      };
      log-file.service.serviceConfig.StandardOutput = "append:/var/log/log-file.log";
      quoted.service.serviceConfig.ExecStart = "'${bin "sleep"}' infinity\n";
      # The module's sandbox entries must survive in the final value.
      sandbox-forced = {
        service.serviceConfig.InaccessiblePaths = lib.mkForce [ ];
        expect = [ "drops wyrmhole sandbox entries" ];
      };
      sandbox-added.service.serviceConfig.InaccessiblePaths = [ "-/srv" ];
      # The effective RestrictAddressFamilies is audited, not the vpn option.
      families-unrestricted = {
        service.serviceConfig.RestrictAddressFamilies = lib.mkForce [ ];
        expect = [ "allows every address family" ];
      };
      families-own = {
        service.serviceConfig.RestrictAddressFamilies = [ "AF_VSOCK" ];
        expect = [ "allows AF_VSOCK" ];
      };
      # Netlink in its own network namespace reaches only that namespace.
      families-netlink.service.serviceConfig.RestrictAddressFamilies = [ "AF_NETLINK" ];
    };

  highAssurance = {
    securityProfile = "highAssurance";
    egress.allowedCidrs = [ "192.0.2.0/24" ];
  };
  # WireGuard settings with one peer at this endpoint.
  peerAt = endpoint: extra: {
    peers = [
      (
        {
          publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
          inherit endpoint;
          allowedIPs = [ "0.0.0.0/0" ];
        }
        // extra
      )
    ];
  };
  hostnamePeer = peerAt "vpn.example.test:51820" { } // {
    dynamicEndpointRefreshSeconds = 300;
  };
in
{
  high-assurance = {
    modules = [
      rootAliases
      accounts
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
        ns = highAssurance;
      })
    ];
    cases =
      serviceValidation
      // services {
        cap-bounding = {
          service.serviceConfig.CapabilityBoundingSet = "0xd";
          expect = [ "undermine confinement" ];
        };
        # Anything but CAP_NET_BIND_SERVICE, not only the dangerous names.
        cap-ambient = {
          service.serviceConfig.AmbientCapabilities = [ "CAP_CHOWN" ];
          expect = [ "undermine confinement" ];
        };
        cap-hidden-exception = {
          service = {
            serviceConfig.CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE CAP_NET_ADMIN" ];
            vpn.allowUnsafeCapabilities = true;
          };
        };
        cap-known = {
          service.serviceConfig.CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
        };
        bounding-omitted = {
          service.serviceConfig.CapabilityBoundingSet = [ ];
          expect = [ "explicit CapabilityBoundingSet" ];
        };
        bounding-omitted-exception = {
          service = {
            serviceConfig.CapabilityBoundingSet = [ ];
            vpn.allowUnsafeCapabilities = true;
          };
        };
        open-file-exception.service = {
          serviceConfig.OpenFile = "/run/nscd/socket:nscd";
          vpn.allowHostSockets = true;
        };
        command-exception = {
          service = {
            serviceConfig.ExecStart = "+${bin "true"}";
            vpn.allowPrivilegedCommands = true;
          };
        };
        legacy-command-exception = {
          service = {
            serviceConfig = {
              PermissionsStartOnly = true;
              ExecReloadPost = "+${bin "true"}";
            };
            vpn.allowPrivilegedCommands = true;
          };
        };
        host-socket-exception = {
          service.vpn.allowHostSockets = true;
          extra.systemd.sockets.host-socket-exception = hostSocket;
        };
        root-exception = {
          service = {
            serviceConfig.User = "%U";
            vpn.allowRoot = true;
          };
        };
      }
      // namespaces {
        ha-no-cidrs = {
          ns = lib.recursiveUpdate highAssurance { egress.allowedCidrs = [ ]; };
          expect = [ "allowedCidrs" ];
        };
        ha-inline-key = {
          ns = highAssurance;
          wg = {
            privateKeyFile = null;
            privateKey = "test-only-not-a-secret";
          };
          expect = [ "privateKey" ];
        };
        ha-inline-psk = {
          ns = highAssurance;
          wg = peerAt "192.0.2.1:51820" { presharedKey = "test-only-not-a-secret"; };
          expect = [ "presharedKey" ];
        };
        ha-insecure-keys = {
          ns = lib.recursiveUpdate highAssurance { wireguard.allowInsecureKeyMaterial = true; };
          expect = [ "allowInsecureKeyMaterial" ];
        };
        ha-weakeners = {
          ns = lib.recursiveUpdate highAssurance {
            dns.allowHostResolverIPC = true;
            wireguard = {
              allowHostnameEndpoints = true;
              endpointPinning.enable = false;
            };
          };
          wg = hostnamePeer // {
            allowedIPsAsRoutes = false;
          };
          expect = [
            "allowHostResolverIPC"
            "allowHostnameEndpoints"
            "allowedIPsAsRoutes"
          ];
        };
        ha-compat-dns = {
          ns = lib.recursiveUpdate highAssurance { dns.mode = "compat"; };
          expect = [ "dns.mode" ];
        };
        ha-all-tunnel = {
          ns = lib.recursiveUpdate highAssurance { egress.mode = "allowAllTunnel"; };
          expect = [ "egress.mode" ];
        };
        ha-config-file = {
          ns = lib.recursiveUpdate highAssurance { wireguard.configFile = "/run/keys/provider.conf"; };
          expect = [
            "rejects wireguard.configFile"
            "configFile already defines the tunnel"
          ];
        };
        ha-connect-dns = {
          ns = highAssurance // {
            connectToHost.tcp = [ 853 ];
          };
          expect = [
            "resolver ports 853: a resolver reached through them resolves names outside the tunnel and bypasses dns.mode = \"strict\". Remove them."
          ];
        };
      };
  };

  enforced = {
    modules = [
      rootAliases
      accounts
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
        ns = {
          servicePolicy = "enforced";
          egress.mode = "allowAllTunnel";
        };
      })
      (mkNamespace {
        name = "ha";
        interface = "wg-ha";
        ns = highAssurance // {
          servicePolicy = "enforced";
        };
      })
    ];
    check =
      config:
      lib.optional (
        !lib.hasInfix "CapabilityBoundingSet=\n" config.systemd.units."bounding-reset.service".text
      ) "an explicit empty CapabilityBoundingSet does not render a clearing directive";
    cases =
      serviceValidation
      // services (
        {
          bounding-safe-name = {
            service.serviceConfig.CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
            expect = [ "empty CapabilityBoundingSet" ];
          };
          ambient-unsafe = {
            service.serviceConfig.AmbientCapabilities = [ "CAP_NET_ADMIN" ];
            expect = [ "empty CapabilityBoundingSet" ];
          };
        }
        //
          family "exception-"
            [ "allowRoot" "allowUnsafeCapabilities" "allowPrivilegedCommands" "allowHostSockets" ]
            (flag: {
              service.vpn.${flag} = true;
              expect = [ "exception flags" ];
            })
        // {
          bounding-omitted = {
            service.serviceConfig.CapabilityBoundingSet = [ ];
            expect = [ "empty CapabilityBoundingSet" ];
          };
          bounding-reset = {
            service.serviceConfig.CapabilityBoundingSet = [ "" ];
          };
          # Bind sources under /run are fine unless they are host IPC.
          bind-staging.service.serviceConfig.BindPaths = [ "/run/staging/media:/media" ];
          bind-host-ipc = {
            service.serviceConfig.BindReadOnlyPaths = [ "/run/nscd:/x" ];
            expect = [ "BindReadOnlyPaths=/run/nscd:/x" ];
          };
          new-privileges = {
            service.serviceConfig.NoNewPrivileges = false;
            expect = [ "NoNewPrivileges" ];
          };
          high-assurance-exception = {
            service.vpn = {
              namespace = "ha";
              allowPrivilegedCommands = true;
            };
            expect = [ "exception flags" ];
          };
          # Another namespace is outside this one.
          "cross@vpnapps" = {
            service.serviceConfig.PrivatePIDs = false;
            extra = mkService "cross@ha" { vpn.namespace = "ha"; };
            expect = [ "shares the account cross with units outside the namespace (cross@ha)" ];
          };
        }
      );
  };

  balanced = {
    modules = [
      accounts
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
      })
      (mkNamespace {
        name = "off";
        interface = "wg-off";
        ns.enable = false;
      })
    ];
    check =
      config:
      let
        legacy = config.services.wyrmhole.namespaces.legacy-ingress;
        units = config.systemd.services;
      in
      lib.optional (
        legacy.publishToHost.tcp != [ 8080 ] || legacy.derived.hostLink.nsAddressIPv4 == null
      ) "the ingress.fromHost.tcp alias does not publish through the host link"
      ++ lib.optional (
        units.module-default.serviceConfig.ProtectHome != "tmpfs"
      ) "a service module's mkDefault does not win over the confinement baseline"
      ++ lib.optional (
        let
          needed = [
            "wireguard-wg0.target"
          ]
          ++ builtins.filter (lib.hasInfix "-peer-") config.systemd.targets.wireguard-wg0.wants;
        in
        lib.length needed < 2 || lib.subtractLists units.plain.after needed != [ ]
      ) "a confined service is not ordered after its WireGuard peers"
      ++ lib.optional (
        map (name: units.${name}.serviceConfig.PrivatePIDs) [
          "static-user"
          "dynamic-shared"
          "dynamic-template@vpn"
          "plain"
        ] != [
          true
          true
          true
          false
        ]
      ) "PrivatePIDs is not on exactly for services whose account another unit may share"
      ++
        lib.optional
          (
            let
              socket = config.systemd.sockets."wyrmhole-connect-host@connect-9000".socketConfig;
              proxy = units."wyrmhole-connect-host@connect-9000".serviceConfig;
            in
            socket.ListenStream != "127.0.0.1:9000"
            || socket.NetworkNamespacePath != "/run/netns/connect"
            || proxy.IPAddressDeny != "any"
            || proxy ? NetworkNamespacePath
            || !lib.hasPrefix "wyrm-proxy-" proxy.User
            || proxy.User == units."wyrmhole-connect-host@connect-9001".serviceConfig.User
            || proxy.TemporaryFileSystem != [ "/run:ro" ]
            || builtins.elem "-/run/dbus" proxy.BindReadOnlyPaths
          )
          "connectToHost does not listen on 127.0.0.1:9000 in the namespace, or its proxy is not localhost-only, sandboxed and on its own user"
      ++ lib.optional (
        let
          lan = port: units."wyrmhole-connect-lan@connect-lan-${port}".serviceConfig;
        in
        !lib.hasSuffix " 192.168.1.20:5432" (lan "5432").ExecStart
        || !lib.hasSuffix " [fd00::20]:443" (lan "9443").ExecStart
        || (lan "9443").IPAddressAllow != "fd00::20"
        || (lan "9443").IPAddressDeny != "any"
        || (lan "9443") ? NetworkNamespacePath
      ) "connectToLan does not proxy from the host to exactly the one address"
      ++ lib.optional (
        lib.subtractLists units.families-merged.serviceConfig.RestrictAddressFamilies [
          "AF_UNIX"
          "AF_INET"
          "AF_NETLINK"
          "AF_PACKET"
        ] != [ ]
      ) "RestrictAddressFamilies is not the union of the module, the service and vpn.extraAddressFamilies"
      ++
        lib.optional
          (
            let
              sandbox = units.runtime-bound.serviceConfig;
            in
            !builtins.elem "/run/postgresql" sandbox.BindReadOnlyPaths
            || !builtins.elem "/run:ro" sandbox.TemporaryFileSystem
            || builtins.elem "-/run/nscd" units.plain.serviceConfig.BindReadOnlyPaths
          )
          "a confined service does not get a private /run with vpn.hostRuntimePaths bound back, and nothing else";
    cases =
      services {
        privileged = {
          service.serviceConfig.ExecStart = "!${bin "true"}";
          warn = [ "commands in ExecStart that the check cannot verify" ];
        };
        plain = {
          service.serviceConfig.ExecStart = "-/bin/echo '+hello' '!hello'";
          noWarn = [ "cannot verify" ];
        };
        # An opt-in acknowledges its risk: no warning remains (noWarn "").
        privileged-acknowledged = {
          service = {
            serviceConfig.ExecStart = "+${bin "true"}";
            vpn.allowPrivilegedCommands = true;
          };
          noWarn = [ "" ];
        };
        cap-balanced = {
          service.serviceConfig.CapabilityBoundingSet = [ "CAP_SYS_PTRACE" ];
          warn = [ "can leave confinement" ];
        };
        cap-acknowledged = {
          service = {
            serviceConfig.CapabilityBoundingSet = [ "CAP_SYS_PTRACE" ];
            vpn.allowUnsafeCapabilities = true;
          };
          noWarn = [ "" ];
        };
        root-acknowledged = {
          service = {
            serviceConfig.User = "root";
            vpn.allowRoot = true;
          };
          noWarn = [ "" ];
        };
        login-balanced = {
          service.serviceConfig = static "alice";
          warn = [ "runs as login user alice" ];
        };
        shared-balanced = {
          service.serviceConfig = static "media" // {
            PrivatePIDs = false;
          };
          warn = [ "shares the account media" ];
        };
        static-user = {
          service.serviceConfig = static "media";
          noWarn = [ "" ];
        };
        numeric-balanced = {
          service.serviceConfig = static "1000";
          warn = [ "numeric User 1000" ];
        };
        protect-proc-balanced = {
          service.serviceConfig.ProtectProc = "default";
          warn = [ "ProtectProc = \"default\"" ];
        };
        # A numeric User elsewhere may be the confined account's uid.
        numeric-sharer = {
          service.serviceConfig = static "fixed" // {
            Type = "forking";
          };
          extra.systemd.services.numeric-sharer-host.serviceConfig = {
            User = "400";
            ExecStart = bin "true";
          };
          warn = [ "shares the account fixed with units outside the namespace (numeric-sharer-host)" ];
        };
        dynamic-shared = {
          extra.systemd.services.dynamic-shared-helper = dynamicAs "dynamic-shared";
          noWarn = [ "" ];
        };
        "dynamic-template@vpn" = {
          extra.systemd.services."dynamic-template@host" = dynamicAs null;
          noWarn = [ "" ];
        };
        pam-balanced = {
          service.serviceConfig.PAMName = "login";
          warn = [ "sets PAMName" ];
        };
        groups-balanced = {
          service.serviceConfig.SupplementaryGroups = [ "wheel" ];
          warn = [ "privileged groups wheel" ];
        };
        open-file-balanced = {
          service.serviceConfig.StandardInput = "file:/run/systemd/resolve/io.systemd.Resolve";
          warn = [ "StandardInput=file:/run/systemd/resolve/io.systemd.Resolve" ];
        };
        open-file-acknowledged = {
          service = {
            serviceConfig.StandardInput = "file:/run/systemd/resolve/io.systemd.Resolve";
            vpn.allowHostSockets = true;
          };
          noWarn = [ "" ];
        };
        sandbox-forced-balanced = {
          service.serviceConfig.InaccessiblePaths = lib.mkForce [ ];
          warn = [ "drops wyrmhole sandbox entries" ];
        };
        private-run-forced = {
          service = {
            serviceConfig.TemporaryFileSystem = lib.mkForce [ ];
            vpn.hostRuntimePaths = [ "/run/postgresql" ];
            serviceConfig.BindReadOnlyPaths = lib.mkForce [ ];
          };
          warn = [
            "TemporaryFileSystem=/run:ro"
            "BindReadOnlyPaths=/run/postgresql"
          ];
        };
        # A confined service sees only its own and the listed /run paths.
        runtime-hidden = {
          service.serviceConfig.ExecStart = "${bin "cat"} --socket=/run/app-socket/app.sock";
          warn = [ ''systemd.services.runtime-hidden.vpn.hostRuntimePaths = [ "/run/app-socket" ];'' ];
        };
        runtime-own = {
          service = {
            serviceConfig = {
              RuntimeDirectory = "runtime-own";
              ExecStart = "${bin "sleep"} infinity /run/runtime-own/pid %t/runtime-own/x";
            };
            environment.APP_CREDENTIALS = "/run/credentials/runtime-own.service/key";
          };
          noWarn = [ "" ];
        };
        runtime-bound = {
          service = {
            vpn.hostRuntimePaths = [ "/run/postgresql" ];
            environment.PGHOST = "/run/postgresql";
          };
          noWarn = [ "" ];
        };
        runtime-refused = {
          service.vpn.hostRuntimePaths = [
            "/run/nscd"
            "/run/docker.sock"
            "/run/user/1000"
          ];
          expect = [ "includes /run/nscd, /run/docker.sock, /run/user/1000, which reaches" ];
        };
        runtime-writable = {
          service.serviceConfig.PIDFile = "/run/runtime-writable.pid";
          warn = [
            ''systemd.services.runtime-writable.serviceConfig.RuntimeDirectory = [ "runtime-writable" ];''
          ];
        };
        bind-listed-again = {
          service.serviceConfig = {
            BindPaths = [ "/run/bind-listed-again/intake:/intake" ];
            ReadWritePaths = [ "/run/bind-listed-again/intake" ];
          };
          warn = [ "lists the bind sources /run/bind-listed-again/intake in ReadWritePaths" ];
          noWarn = [
            "names /run"
            "writes /run"
          ];
        };
        runtime-host-command = {
          service = {
            serviceConfig.ExecStartPre = "+${bin "rm"} -f /run/runtime-host-command.stale";
            environment.PATH = lib.mkForce "/run/wrappers/bin";
          };
          noWarn = [ "names /run" ];
        };
        # Any of these would replace the private /run with the host's.
        run-read-write = {
          service.serviceConfig.ReadWritePaths = [ "/run" ];
          expect = [ "ReadWritePaths mounts /run over the private /run" ];
        };
        run-bind = {
          service.serviceConfig.BindPaths = [ "/run" ];
          expect = [ "BindPaths mounts /run over the private /run" ];
        };
        run-bind-read-only = {
          service.serviceConfig.BindReadOnlyPaths = [ "/run:/run" ];
          expect = [ "BindReadOnlyPaths mounts /run:/run over the private /run" ];
        };
        # The command comes from a packaged unit the check cannot see.
        packaged = {
          service.serviceConfig.ExecStart = lib.mkForce [ ];
          warn = [ "has no ExecStart in Nix" ];
        };
        packaged-acknowledged = {
          service = {
            serviceConfig.ExecStart = lib.mkForce [ ];
            vpn.allowPrivilegedCommands = true;
          };
          noWarn = [ "" ];
        };
        ld-path = {
          service.environment.LD_LIBRARY_PATH = "/opt/lib";
          warn = [ "LD_LIBRARY_PATH replaces the module's nss-systemd path" ];
        };
        # A nixpkgs-style mkDefault wins over the module's baseline.
        module-default.service.serviceConfig.ProtectHome = lib.mkDefault "tmpfs";
        # Systemd boolean strings are booleans.
        string-booleans = {
          service.serviceConfig = {
            DynamicUser = "yes";
            PrivateNetwork = "yes";
          };
          expect = [ "PrivateNetwork" ];
        };
        families-merged = {
          service = {
            serviceConfig.RestrictAddressFamilies = [ "AF_NETLINK" ];
            vpn.extraAddressFamilies = [ "AF_PACKET" ];
          };
          warn = [
            "allows AF_PACKET"
            "extraAddressFamilies is deprecated"
          ];
        };
        root-balanced = {
          service.serviceConfig.User = "root";
          expect = [ "non-root" ];
        };
        # The pre-rename option name still works, and says so.
        root-opt-out = {
          service = {
            serviceConfig.User = "root";
            vpn.allowRootInHighAssurance = true;
          };
          warn = [ "allowRootInHighAssurance is renamed" ];
        };
        # A store path is a valid ExecStart, not only a string.
        derivation-command = {
          service.serviceConfig.ExecStart = pkgs.writeShellScript "derivation-command" "exec sleep infinity";
        };
        no-namespace = {
          service.vpn.namespace = null;
          expect = [ "vpn.namespace" ];
        };
        unknown-namespace = {
          service.vpn.namespace = "missing";
          expect = [ "unknown namespace" ];
        };
        disabled-namespace = {
          service.vpn.namespace = "off";
          expect = [ "disabled namespace" ];
        };
        manual-netns = {
          service.serviceConfig.NetworkNamespacePath = "/run/netns/elsewhere";
          expect = [ "NetworkNamespacePath" ];
        };
        joins-namespace = {
          service.unitConfig.JoinsNamespaceOf = "other.service";
          expect = [ "JoinsNamespaceOf" ];
        };
        private-network = {
          service.serviceConfig.PrivateNetwork = true;
          expect = [ "PrivateNetwork" ];
        };
        interface-restriction = {
          service.serviceConfig.RestrictNetworkInterfaces = "wg0";
          warn = [ "RestrictNetworkInterfaces" ];
        };
        raw-join = {
          service = {
            vpn.enable = false;
            serviceConfig.NetworkNamespacePath = "/run/netns/vpnapps";
          };
          warn = [ "vpn.enable" ];
        };
      }
      // {
        socket-mismatch = {
          anchor = "systemd.sockets.socket-mismatch";
          module = lib.recursiveUpdate (mkService "socket-mismatch" { vpn.enable = false; }) {
            systemd.sockets.socket-mismatch = hostSocket // {
              vpn = {
                enable = true;
                namespace = "vpnapps";
              };
            };
          };
          expect = [ "vpn.enable" ];
        };
        socket-manual-netns = {
          anchor = "systemd.sockets.socket-manual-netns";
          module = lib.recursiveUpdate (mkService "socket-manual-netns" { }) {
            systemd.sockets.socket-manual-netns = hostSocket // {
              vpn = {
                enable = true;
                namespace = "vpnapps";
              };
              socketConfig.NetworkNamespacePath = "/run/netns/elsewhere";
              unitConfig.JoinsNamespaceOf = "other.service";
            };
          };
          expect = [
            "NetworkNamespacePath"
            "JoinsNamespaceOf"
          ];
        };
        # nixpkgs binds the host's /run into Transmission's root directory;
        # the example removes it.
        transmission-nixpkgs = {
          anchor = "systemd.services.transmission";
          module = {
            services.transmission.enable = true;
            systemd.services.transmission.vpn = {
              enable = true;
              namespace = "vpnapps";
              allowPrivilegedCommands = true;
            };
          };
          expect = [ "BindPaths mounts /run over the private /run" ];
        };
        socket-run = {
          anchor = "systemd.sockets.socket-run";
          module = lib.recursiveUpdate (mkService "socket-run" { }) {
            systemd.sockets.socket-run = hostSocket // {
              vpn = {
                enable = true;
                namespace = "vpnapps";
              };
              socketConfig.ReadOnlyPaths = [ "/var/run/" ];
            };
          };
          expect = [ "ReadOnlyPaths mounts /var/run/ over the private /run" ];
        };
        # Namespace names reach unit names and paths; pure.nix tests the pattern.
        bad-name = {
          anchor = "";
          module = mkNamespace {
            name = "-vpnapps";
            interface = "wg-bad-name";
          };
          expect = [ "namespaces keys" ];
        };
      }
      // namespaces {
        "vpn.apps-1" = { };
        inline-key = {
          wg = {
            privateKeyFile = null;
            privateKey = "test-only-not-a-secret";
          };
          expect = [ "inline" ];
        };
        inline-key-exception = {
          ns.wireguard.allowInsecureKeyMaterial = true;
          wg = {
            privateKeyFile = null;
            privateKey = "test-only-not-a-secret";
          };
          noWarn = [ "" ];
        };
        store-key = {
          wg.privateKeyFile = "/nix/store/example-private-key";
          expect = [ "Nix-store" ];
        };
        legacy-ingress = {
          ns.ingress.fromHost.tcp = [ 8080 ];
          warn = [ "renamed to publishToHost.tcp" ];
        };
        removed-icmp = {
          ns.egress.allowEssentialIcmp = true;
          warn = [ "allowEssentialIcmp was removed" ];
        };
        removed-veth-names = {
          ns.hostLink.hostIf = "eth0";
          expect = [ "hostLink.hostIf and hostLink.nsIf were removed" ];
        };
        ipv6-address-disabled = {
          wg.ips = [
            "10.64.0.2/32"
            "fd00::2/128"
          ];
          expect = [ "rejects the IPv6 tunnel addresses" ];
        };
        ipv6-peer-route-disabled = {
          wg = peerAt "192.0.2.1:51820" {
            allowedIPs = [
              "0.0.0.0/0"
              "::/0"
            ];
          };
          expect = [ "rejects the IPv6 peer ranges ::/0" ];
        };
        ipv6-server-disabled = {
          ns.dns.servers = [ "2001:db8::53" ];
          expect = [ "IPv6" ];
        };
        ipv6-cidr-disabled = {
          ns.egress.allowedCidrs = [ "2001:db8::/64" ];
          expect = [ "allowedCidrs" ];
        };
        ipv6-without-routes = {
          ns.ipv6.mode = "tunnel";
          expect = [ "IPv6 routes" ];
        };
        own-socket-namespace = {
          ns.wireguard.socketNamespace = "own-socket-namespace";
          expect = [ "socketNamespace" ];
        };
        hostname-endpoint = {
          ns.wireguard.endpointPinning.enable = false;
          wg = hostnamePeer;
          # The IP address comes first, the opt-in second, in one message.
          expect = [
            "getent ahostsv4 vpn.example.test"
            "allowHostnameEndpoints = true"
          ];
        };
        hostname-allowed = {
          ns.wireguard = {
            allowHostnameEndpoints = true;
            endpointPinning.enable = false;
          };
          wg = hostnamePeer;
          noWarn = [ "" ];
        };
        hostname-no-refresh = {
          ns.wireguard = {
            allowHostnameEndpoints = true;
            endpointPinning.enable = false;
          };
          wg = hostnamePeer // {
            dynamicEndpointRefreshSeconds = 0;
          };
          expect = [ "refresh" ];
        };
        pin-hostname = {
          ns.wireguard = {
            allowHostnameEndpoints = true;
            endpointPinning.enable = true;
          };
          wg = hostnamePeer;
          expect = [ "literal IP" ];
        };
        pin-fwmark = {
          ns.wireguard.endpointPinning.enable = true;
          wg.fwMark = "999";
          expect = [ "fwMark" ];
        };
        pin-unmanaged-socket-namespace = {
          ns.wireguard = {
            endpointPinning.enable = true;
            socketNamespace = "uplink";
          };
          warn = [ "uplink" ];
        };
        endpoint-no-port = {
          wg = peerAt "192.0.2.1" { };
          expect = [ "endpoint" ];
        };
        endpoint-ipv6 = {
          ns.wireguard.endpointPinning.enable = true;
          wg = peerAt "[2001:db8::1]:51820" { };
        };
        endpoint-ipv6-unbracketed = {
          wg = peerAt "2001:db8::1:51820" { };
          expect = [ "endpoint" ];
        };
        resolver-ipc = {
          ns.dns.allowHostResolverIPC = true;
          noWarn = [ "" ];
        };
        # The shorthand and a full interface definition: the shorthand would be ignored.
        shorthand-both = {
          ns.wireguard = {
            privateKeyFile = "/run/keys/shorthand";
            addresses = [ "10.64.0.2/32" ];
            peer = {
              publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
              endpoint = "198.51.100.1:51820";
            };
          };
          expect = [ "wireguard.peer is ignored" ];
        };
        connect = {
          ns.connectToHost.tcp = [
            9000
            9000
            9001
          ];
        };
        connect-dns = {
          ns.connectToHost.tcp = [
            53
            9050
          ];
          expect = [ "includes the resolver ports 53" ];
        };
        connect-dns-acknowledged.ns = {
          connectToHost.tcp = [ 53 ];
          dns.allowHostResolverIPC = true;
        };
        connect-clash = {
          ns = {
            connectToHost.tcp = [ 8080 ];
            publishToHost.tcp = [ 8080 ];
          };
          expect = [ "ports 8080 are also listeners" ];
        };
        # connectToHost listens on TCP only, so the same UDP port is free.
        connect-udp.ns = {
          connectToHost.tcp = [ 8080 ];
          publishToHost.udp = [ 8080 ];
        };
        connect-clash-published = {
          ns = {
            connectToHost.tcp = [ 8081 ];
            publishToLocalhost.tcp = [
              {
                port = 8081;
                hostPort = 18081;
              }
            ];
          };
          expect = [ "ports 8081 are also listeners" ];
        };
        connect-lan.ns = {
          connectToLan.tcp = [
            {
              address = "192.168.1.20";
              port = 5432;
            }
            {
              address = "fd00::20";
              port = 443;
              localPort = 9443;
            }
          ];
        };
        connect-lan-dns = {
          ns.connectToLan.tcp = [
            {
              address = "192.168.1.1";
              port = 53;
              localPort = 5300;
            }
          ];
          expect = [ "includes the resolver ports 53" ];
        };
        connect-lan-clash = {
          ns = {
            connectToHost.tcp = [ 8082 ];
            connectToLan.tcp = [
              {
                address = "192.168.1.20";
                port = 8082;
              }
            ];
            publishToHost.tcp = [ 8082 ];
          };
          expect = [
            "ports 8082 are also listeners"
            "use the namespace ports 8082 more than once"
          ];
        };
        mdns-without-avahi = {
          ns.publishToLan.tcp = [
            {
              port = 18095;
              mdns.name = "Web";
            }
          ];
          expect = [ "needs the host's Avahi" ];
        };
        # A repeated port is one listener; a second host port is another.
        published.ns = {
          publishToLocalhost.tcp = [
            18090
            18090
          ];
          publishToLan.tcp = [
            {
              port = 18090;
              hostPort = 18091;
            }
          ];
        };
        # The file and Nix settings for the same tunnel.
        config-file-and-interface = {
          ns.wireguard.configFile = "/run/keys/provider.conf";
          expect = [ "configFile already defines the tunnel" ];
        };
      };
  };

  # Global checks need one evaluation each: their messages name no unit.
  disabled-service = {
    modules = [
      { services.wyrmhole.enable = lib.mkForce false; }
      (mkService "probe" { })
    ];
    cases.refused = {
      anchor = "";
      expect = [ "refusing to run without confinement" ];
    };
  };

  disabled-socket = {
    modules = [
      { services.wyrmhole.enable = lib.mkForce false; }
      {
        systemd.sockets.probe = hostSocket // {
          vpn.enable = true;
        };
      }
    ];
    cases.refused = {
      anchor = "";
      expect = [ "refusing to run without confinement" ];
    };
  };

  # A WireGuard interface named like another namespace's derived veth.
  interface-collision = {
    modules = [
      (mkNamespace {
        name = "first";
        interface = "wg-first";
        ns.publishToHost.tcp = [ 8080 ];
      })
      (mkNamespace {
        name = "second";
        interface = names.hostLinkInterface "host" "first";
      })
    ];
    cases.collision = {
      anchor = "";
      expect = [ "unique" ];
    };
  };

  # Two namespaces left on the default interface: one message, no cascade.
  shared-default-interface = {
    modules = [
      (mkNamespace {
        name = "first";
        interface = "wg0";
      })
      { services.wyrmhole.namespaces.second.dns.servers = [ "10.64.0.1" ]; }
    ];
    cases.shared = {
      anchor = "";
      expect = [ "Namespaces first, second share WireGuard interface wg0" ];
    };
  };

  # The peer shorthand refreshes a hostname endpoint by itself.
  hostname-shorthand = {
    modules = [
      {
        services.wyrmhole.namespaces.vpnapps = {
          dns.servers = [ "10.64.0.1" ];
          wireguard = {
            interface = "wg-short";
            privateKeyFile = "/run/keys/wg-short";
            addresses = [ "10.64.0.2/32" ];
            allowHostnameEndpoints = true;
            endpointPinning.enable = false;
            peer = {
              publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
              endpoint = "vpn.example.test:51820";
            };
          };
        };
      }
    ];
    check =
      config:
      lib.optional (
        config.networking.wireguard.interfaces.wg-short.dynamicEndpointRefreshSeconds != 300
      ) "the peer shorthand does not refresh a hostname endpoint";
    # Hostname endpoints are acknowledged: no warning.
    cases.shorthand = {
      anchor = "services.wyrmhole.namespaces.vpnapps";
      noWarn = [ "" ];
    };
  };

  # The provider's file alone is a complete tunnel, without warnings.
  config-file = {
    modules = [
      { services.wyrmhole.namespaces.vpnapps.wireguard.configFile = "/run/keys/provider.conf"; }
      (mkService "probe" { })
    ];
    check =
      config:
      let
        inherit (config.systemd) services;
      in
      lib.optional (
        config.networking.wireguard.interfaces != { }
      ) "configFile also defines a networking.wireguard interface"
      ++ lib.optional (
        !lib.elem "wyrmhole-config-file@vpnapps.service" services."wyrmhole-netns@vpnapps".bindsTo
      ) "the firewall loads before the resolvers it includes are written"
      ++ lib.optional (lib.elem "network-online.target" services.wireguard-wg0.after) "the tunnel waits for the network"
      # As for a tunnel that nixpkgs defines.
      ++ lib.optional (
        !lib.elem "wireguard-wg0.target" services.probe.after || !config.systemd.targets ? wireguard-wg0
      ) "a confined service is not ordered after the target of its tunnel";
    cases.alone = {
      anchor = "services.wyrmhole.namespaces.vpnapps";
      noWarn = [ "" ];
    };
  };

  # The port that a provider assigns.
  port-forwarding = {
    modules = [
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
        ns = {
          portForwarding.enable = true;
          publishToLocalhost.tcp = [ 8080 ];
        };
      })
      (mkNamespace {
        name = "plain";
        interface = "wg-plain";
      })
    ];
    check =
      config:
      let
        units = config.systemd.services;
        app = units.port-app;
        restart = units.${names.portChangedUnit "vpnapps"}.serviceConfig.ExecStart;
      in
      lib.optional (
        !lib.elem "-${(names.portForwardingOutputs "vpnapps").environment}" app.serviceConfig.EnvironmentFile
        || !lib.elem "${names.portForwardingUnit "vpnapps"}.service" app.after
        || !lib.hasInfix " try-restart port-app.service" restart
      ) "port-app does not get the forwarded port, or no restart when it changes"
      ++ lib.optional (
        units ? ${names.portForwardingUnit "plain"}
      ) "a namespace without portForwarding has its unit";
    cases = services {
      port-app.service.vpn.forwardedPortVariable = "PORT";
      port-elsewhere = {
        service.vpn = {
          namespace = "plain";
          forwardedPortVariable = "PORT";
        };
        expect = [ "needs services.wyrmhole.namespaces.plain.portForwarding.enable" ];
      };
      port-bind = {
        service.vpn = {
          forwardedPortVariable = "PORT";
          restrictBind = true;
        };
        expect = [ "known only at run time" ];
      };
    };
  };

  containers =
    let
      container = settings: {
        virtualisation.oci-containers.containers = lib.mapAttrs (
          _: lib.recursiveUpdate { image = "app"; }
        ) settings;
      };
      refused = lib.mapAttrs (
        name: case: {
          anchor = "virtualisation.oci-containers.containers.${name}";
          module = container { ${name} = lib.recursiveUpdate { vpn.enable = true; } case.settings; };
          inherit (case) expect;
        }
      );
    in
    {
      modules = [
        {
          # nixpkgs reads both for a container of another user.
          users.users.alice = {
            isNormalUser = true;
            linger = false;
          };
        }
        (mkNamespace {
          name = "vpnapps";
          interface = "wg0";
        })
        (mkNamespace {
          name = "assured";
          interface = "wg-assured";
          ns.servicePolicy = "enforced";
        })
        { services.wyrmhole.defaultNamespace = "vpnapps"; }
        (container {
          free.ports = [ "8081:80" ];
          app = {
            vpn.enable = true;
            capabilities.CHOWN = true;
            extraOptions = [ "--memory=1g" ];
            volumes = [
              "/var/lib/app:/data"
              "named:/cache"
            ];
          };
        })
      ];
      check =
        config:
        let
          inherit (config.virtualisation.oci-containers.containers) app free;
          unit = config.systemd.services.podman-app;
        in
        lib.optional (
          app.networks != [ "ns:/run/netns/vpnapps" ]
          || !lib.any (lib.hasSuffix ":/etc/resolv.conf:ro") app.volumes
          || !lib.elem "wireguard-wg0.service" unit.bindsTo
          || !lib.elem "wireguard-wg0.target" unit.after
        ) "the container app does not join the namespace, its resolver and its tunnel"
        ++ lib.optional (
          free.networks != [ ] || free.volumes != [ ]
        ) "a container without vpn.enable changed";
      cases =
        refused {
          published = {
            settings.ports = [ "8080:80" ];
            expect = [ "ports has no effect" ];
          };
          networked = {
            settings.networks = [ "bridge" ];
            expect = [ "networks is set by wyrmhole" ];
          };
          privileged = {
            settings.privileged = true;
            expect = [ "privileged lets the container" ];
          };
          capable = {
            settings.capabilities.NET_ADMIN = true;
            expect = [ "grants NET_ADMIN" ];
          };
          rootless = {
            settings.podman.user = "alice";
            expect = [ "podman.user must be root" ];
          };
          options = {
            settings.extraOptions = [
              "--network=host"
              "-v/run:/run"
              "-itv/run:/run"
              "--rootfs"
              "-eMODE=private"
              "--memory=1g"
            ];
            expect = [ "Podman options --network=host, -v/run:/run, -itv/run:/run, --rootfs in" ];
          };
          mounted = {
            settings.volumes = [
              "/var/run/docker.sock:/var/run/docker.sock"
              "/run:/host/run:ro"
              "/nix/var/nix/daemon-socket:/nix/var/nix/daemon-socket"
              "/:/host"
            ];
            expect = [ "docker.sock:/var/run/docker.sock, /run:/host/run:ro, /nix/var" ];
          };
          hidden = {
            settings.volumes = [
              "./run:/host"
              "/proc/1/root/run:/host2"
            ];
            expect = [ "volumes mounts ./run:/host, /proc/1/root/run:/host2, which" ];
          };
          resolver = {
            settings.volumes = [ "/etc/hosts:/etc/hosts" ];
            expect = [ "must keep the /etc/hosts that wyrmhole mounts" ];
          };
          resolverless = {
            settings.volumes = lib.mkForce [ ];
            expect = [ "must keep the /etc/resolv.conf and /etc/hosts" ];
          };
          assured = {
            settings.vpn.namespace = "assured";
            expect = [ "rejects containers" ];
          };
          unknown = {
            settings.vpn.namespace = "missing";
            expect = [ "unknown or disabled namespace missing" ];
          };
        }
        // {
          # The setting of services, on the unit of a container.
          unit = {
            anchor = "systemd.services.podman-other";
            module.imports = [
              (container { other = { }; })
              { systemd.services.podman-other.vpn.enable = true; }
            ];
            expect = [ "vpn.enable confines Podman and not the container" ];
          };
          variable = {
            anchor = "systemd.services.podman-told";
            module.imports = [
              (container { told.vpn.enable = true; })
              { systemd.services.podman-told.vpn.forwardedPortVariable = "PORT"; }
            ];
            expect = [ "A container cannot use it" ];
          };
        };
    };

  # The host's Avahi announces ports only if it is allowed to.
  announced =
    let
      announcing = publish: {
        modules = [
          (mkNamespace {
            name = "vpnapps";
            interface = "wg0";
            ns.publishToLan.tcp = [
              {
                port = 8080;
                mdns.name = "Web";
              }
            ];
          })
          {
            services.avahi = {
              enable = true;
              settings = { inherit publish; };
            };
          }
        ];
      };
    in
    announcing {
      disable-publishing = false;
      publish-addresses = true;
    }
    // {
      check =
        config:
        lib.optional (
          config.services.avahi.extraServiceFiles == { }
        ) "the host does not announce the published port";
      cases = { };
    };
  announced-default = {
    modules = [
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
        ns.publishToLan.tcp = [
          {
            port = 8080;
            mdns.name = "Web";
          }
        ];
      })
      { services.avahi.enable = true; }
    ];
    cases.silent = {
      anchor = "services.wyrmhole.namespaces.vpnapps";
      expect = [ "in services.avahi.settings.publish, disable-publishing = false" ];
    };
  };

  # Docker has no way to join a namespace by path.
  docker = {
    modules = [
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
      })
      {
        virtualisation.oci-containers = {
          backend = "docker";
          containers.app = {
            image = "app";
            vpn.enable = true;
          };
        };
      }
    ];
    cases.app = {
      anchor = "virtualisation.oci-containers.containers.app";
      expect = [ "backend = \"podman\"" ];
    };
  };

  # Two services cannot share one port of the host.
  host-port-collision = {
    modules = [
      (mkNamespace {
        name = "first";
        interface = "wg-first";
        ns.publishToLocalhost.tcp = [ 8080 ];
      })
      (mkNamespace {
        name = "second";
        interface = "wg-second";
        ns.publishToLan.tcp = [ 8080 ];
      })
    ];
    cases.collision = {
      anchor = "";
      expect = [ "Host ports in publishToLocalhost.tcp and publishToLan.tcp" ];
    };
  };

  # nixpkgs WireGuard treats a namespace named init as the host's.
  reserved-name = {
    modules = [
      (mkNamespace {
        name = "init";
        interface = "wg0";
      })
    ];
    cases.init = {
      anchor = "";
      expect = [ "\"init\" is reserved" ];
    };
  };

  # nixpkgs' networkd backend cannot move interfaces into namespaces.
  networkd = {
    modules = [
      { networking.useNetworkd = true; }
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
      })
    ];
    cases.backend = {
      anchor = "";
      expect = [
        "set networking.wireguard.useNetworkd = false"
        "interfaceNamespace cannot be used with networkd"
      ];
    };
  };

  missing-interface = {
    modules = [
      {
        services.wyrmhole.namespaces.vpnapps = {
          enable = true;
          wireguard.interface = "wg-missing";
          dns.servers = [ "10.64.0.1" ];
        };
        # Without any key, nixpkgs passes null to writeText (deprecated).
        networking.wireguard.interfaces.wg-missing.privateKeyFile = "/run/keys/wg-missing";
      }
    ];
    cases.missing = {
      anchor = "";
      expect = [ "wg-missing" ];
    };
  };

  # Configurations from before the project was called Wyrmhole.
  old-option-names =
    let
      new = mkNamespace {
        name = "old";
        interface = "wg-old";
      };
    in
    {
      modules = [
        {
          services.vpnConfinement = {
            defaultNamespace = "old";
            inherit (new.services.wyrmhole) namespaces;
          };
          inherit (new) networking;
        }
        {
          systemd.services.client = {
            vpn.enable = true;
            serviceConfig = {
              DynamicUser = true;
              ExecStart = "${bin "sleep"} infinity";
            };
          };
        }
      ];
      cases.renamed = {
        anchor = "services.vpnConfinement";
        warn = [
          "renamed to `services.wyrmhole.namespaces'"
          "renamed to `services.wyrmhole.defaultNamespace'"
        ];
      };
      check =
        config:
        lib.optional (
          config.systemd.services.client.serviceConfig.NetworkNamespacePath or null != names.netnsPath "old"
        ) "the service is not in the namespace that the old options declare";
    };
}
