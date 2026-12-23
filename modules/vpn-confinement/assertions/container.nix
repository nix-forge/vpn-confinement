# Checks of the containers in a namespace. A container is isolated by Podman, so
# these keep that isolation: its network, its capabilities and its mounts.
{
  lib,
  config,
  # An assertion with its message.
  check,
  # Host paths that confined services must not see.
  maskedPaths,
  # The mounts that containers.nix adds.
  containerVolumes,
}:
let
  inherit (lib) concatStringsSep optionals;
  cfg = config.services.vpnConfinement;
  names = import ../names.nix { inherit lib; };
  audit = import ../service-audit.nix { inherit lib; };
  containers = config.virtualisation.oci-containers;

  # Podman options that change what the module sets or what these checks read.
  # Short options can be written together, as in -itv.
  refused =
    option:
    builtins.match "--(add-host|cap-add|device|dns|hooks-dir|hosts-file|ipc|mount|net|network|no-hosts|pid|pod|pod-id-file|privileged|publish|publish-all|rootfs|security-opt|volume|volumes-from)(=.*)?|-[ditqP]*[Ppv].*" option
    != null;

  checkContainer =
    containerName: container:
    let
      c = "virtualisation.oci-containers.containers.${containerName}";
      name = container.vpn.namespace;
      shown = if name == null then "<unset>" else name;
      ns = cfg.namespaces.${toString name} or null;
      capabilities = lib.attrNames (lib.filterAttrs (_: value: value == true) container.capabilities);
      dangerous = builtins.filter audit.dangerousForContainer capabilities;
      options = builtins.filter refused (container.preRunExtraOptions ++ container.extraOptions);
      volumes = builtins.filter (
        volume:
        # A relative path; anything else is the name of a volume.
        lib.hasPrefix "." volume
        ||
          lib.hasPrefix "/" volume
          && audit.reachesHostIPC maskedPaths (builtins.head (lib.splitString ":" volume))
      ) container.volumes;
      target = volume: builtins.elemAt (lib.splitString ":" volume ++ [ "" ]) 1;
      own = containerVolumes name ns;
      replaced = builtins.filter (
        path:
        builtins.filter (volume: target volume == path) container.volumes
        != builtins.filter (volume: target volume == path) own
      ) (map target own);
    in
    [
      (check (name != null)
        "${c}.vpn.enable requires vpn.namespace, or services.vpnConfinement.defaultNamespace (set automatically when exactly one namespace is enabled)."
      )
      (check (
        name == null || (ns != null && ns.enable)
      ) "${c}.vpn.namespace references unknown or disabled namespace ${shown}.")
    ]
    ++ optionals (ns != null) [
      (check (containers.backend == "podman")
        "${c}.vpn.enable needs virtualisation.oci-containers.backend = \"podman\": Docker cannot join a network namespace by its path."
      )
      (check ((container.podman.user or "root") == "root")
        "${c}.podman.user must be root: rootless Podman cannot join the namespace. The processes in the container can still run as another user, with ${c}.user."
      )
      (check (container.networks == [ (names.containerNetwork name) ])
        "${c}.networks is set by vpn-confinement; remove other networks, which are outside the namespace."
      )
      (check (container.ports == [ ])
        "${c}.ports has no effect in a VPN confinement namespace. Use services.vpnConfinement.namespaces.${shown}.publishToLocalhost.tcp or publishToLan.tcp with the port inside the container."
      )
      (check (
        !container.privileged
      ) "${c}.privileged lets the container change the namespace firewall and reach the host. Remove it.")
      (check (dangerous == [ ])
        "${c}.capabilities grants ${concatStringsSep ", " dangerous}, which can undermine confinement. Remove them."
      )
      (check (options == [ ])
        "${c} has the Podman options ${concatStringsSep ", " options} in extraOptions or preRunExtraOptions, which vpn-confinement sets itself or cannot check. Remove them, and use volumes for mounts."
      )
      (check (volumes == [ ])
        "${c}.volumes mounts ${concatStringsSep ", " volumes}, which reaches a host resolver, service manager or container engine that acts outside the tunnel. Remove it."
      )
      (check (replaced == [ ])
        "${c}.volumes must keep the ${concatStringsSep " and " replaced} that vpn-confinement mounts, and mount nothing else there."
      )
      (check (ns.securityProfile != "highAssurance" && ns.servicePolicy != "enforced")
        "${c} is in namespace ${shown}, whose securityProfile = \"highAssurance\" or servicePolicy = \"enforced\" rejects containers, because evaluation cannot check what runs in an image."
      )
    ];
in
{
  assertions = lib.concatLists (
    lib.mapAttrsToList checkContainer (
      lib.filterAttrs (_: container: container.vpn.enable) containers.containers
    )
  );
  warnings = [ ];
}
