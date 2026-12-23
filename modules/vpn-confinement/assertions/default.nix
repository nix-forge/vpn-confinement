# Cross-option checks: here those that span the whole configuration, next to
# this file those of each namespace and of each unit. Format checks live in
# the option types (types.nix).
{
  lib,
  config,
  pkgs,
  ...
}:
let
  inherit (lib)
    all
    concatMap
    concatStringsSep
    filterAttrs
    mapAttrsToList
    optional
    optionals
    ;
  cfg = config.services.vpnConfinement;
  names = import ../names.nix { inherit lib; };
  services = config.systemd.services;
  sockets = config.systemd.sockets;
  namespaces = filterAttrs (_: ns: ns.enable) cfg.namespaces;
  confined = filterAttrs (_: unit: unit.vpn.enable);
  check = assertion: message: { inherit assertion message; };
  duplicates =
    values: lib.attrNames (filterAttrs (_: same: lib.length same > 1) (lib.groupBy toString values));
  unique =
    what: values:
    check (duplicates values == [ ])
      "${what} must be unique across enabled namespaces; duplicated: ${concatStringsSep ", " (duplicates values)}.";
  sandbox = import ../sandbox.nix {
    inherit lib pkgs;
    systemd = config.systemd.package;
  };
  proxiedPorts = ns: lib.unique ns.publishToLocalhost.tcp ++ lib.unique ns.publishToLan.tcp;
  # Namespaces by WireGuard interface. A shared interface gets one message;
  # the checks that would only repeat it are skipped.
  interfaceUsers = lib.groupBy (name: namespaces.${name}.wireguard.interface) (
    lib.attrNames namespaces
  );
  shared = filterAttrs (_: users: lib.length users > 1) interfaceUsers;

  # Each yields { assertions; warnings; }.
  findings = [
    (import ./namespace.nix {
      inherit
        lib
        config
        check
        namespaces
        shared
        proxiedPorts
        ;
    })
    (import ./unit.nix {
      inherit
        lib
        config
        check
        namespaces
        ;
      inherit (sandbox) libraryPath;
    })
    (import ./container.nix {
      inherit lib config check;
      maskedPaths = (sandbox.ipcMasks false).InaccessiblePaths;
      inherit (sandbox) containerVolumes;
    })
  ];
in
{
  config = lib.mkMerge [
    {
      assertions = [
        (check
          (
            cfg.enable
            || (
              confined services == { }
              && confined sockets == { }
              && confined config.virtualisation.oci-containers.containers == { }
            )
          )
          "vpn-enabled services, sockets or containers require services.vpnConfinement.enable = true; refusing to run without confinement. Declare a namespace in services.vpnConfinement.namespaces; enable defaults to true once one exists."
        )
      ];
    }
    (lib.mkIf cfg.enable {
      assertions = [
        (check
          (all (name: builtins.match names.namespaceNamePattern name != null && name != "init") (
            lib.attrNames cfg.namespaces
          ))
          "services.vpnConfinement.namespaces keys must begin and end with an alphanumeric character, contain only [A-Za-z0-9_.-], and be at most 64 characters. \"init\" is reserved: nixpkgs WireGuard treats it as the host namespace."
        )
        (check (
          cfg.defaultNamespace == null || cfg.namespaces ? ${cfg.defaultNamespace}
        ) "services.vpnConfinement.defaultNamespace must exist in services.vpnConfinement.namespaces.")
        (check (namespaces == { } || !config.networking.wireguard.useNetworkd)
          "services.vpnConfinement moves WireGuard interfaces into namespaces, which only the scripted WireGuard backend supports; set networking.wireguard.useNetworkd = false. Host networking can stay on systemd-networkd."
        )
        (unique "WireGuard and host-link interface names" (
          lib.attrNames interfaceUsers
          ++ concatMap (
            ns:
            optionals ns.derived.hostLink.enable [
              ns.derived.hostLink.hostInterface
              ns.derived.hostLink.nsInterface
            ]
          ) (lib.attrValues namespaces)
        ))
        (unique "Host ports in publishToLocalhost.tcp and publishToLan.tcp (which includes localhost)" (
          concatMap (ns: map (entry: entry.hostPort) (proxiedPorts ns)) (lib.attrValues namespaces)
        ))
        (unique "Host-link subnets" (
          concatMap (ns: optional ns.derived.hostLink.enable ns.derived.hostLink.subnetIPv4) (
            lib.attrValues namespaces
          )
        ))
        (unique "Endpoint-pinning fwMarks" (
          concatMap (
            ns:
            optional (
              ns.wireguard.endpointPinning.enable && !(shared ? ${ns.wireguard.interface})
            ) ns.wireguard.endpointPinning.fwMark
          ) (lib.attrValues namespaces)
        ))
      ]
      ++ mapAttrsToList (
        interface: users:
        check false "Namespaces ${concatStringsSep ", " users} share WireGuard interface ${interface}; wireguard.interface defaults to \"wg0\". Give each namespace its own interface, for example services.vpnConfinement.namespaces.${lib.last users}.wireguard.interface = \"wg1\"."
      ) shared
      ++ concatMap (finding: finding.assertions) findings;

      warnings = concatMap (finding: finding.warnings) findings;
    })
  ];
}
