# Podman containers in a namespace: virtualisation.oci-containers.containers.<name>.vpn.
#
# Podman joins the namespace instead of making a network of its own, and the
# container gets the namespace's resolv.conf. Its image is its sandbox, so the
# checks of confined services do not apply; assertions/container.nix has others.
{
  lib,
  config,
  pkgs,
  ...
}:
let
  inherit (lib)
    literalExpression
    mkEnableOption
    mkIf
    mkOption
    types
    ;
  cfg = config.services.vpnConfinement;
  names = import ./names.nix { inherit lib; };
  vpnTypes = import ./types.nix { inherit lib; };
  sandbox = import ./sandbox.nix {
    inherit lib pkgs;
    systemd = config.systemd.package;
  };
  confined = lib.filterAttrs (
    _: container: container.vpn.enable && cfg.namespaces ? ${toString container.vpn.namespace}
  ) config.virtualisation.oci-containers.containers;

  container =
    { config, ... }:
    let
      name = toString config.vpn.namespace;
    in
    {
      options.vpn = {
        enable = mkEnableOption "running this container in a VPN confinement namespace (Podman only)";
        namespace = mkOption {
          type = types.nullOr vpnTypes.namespaceName;
          default = cfg.defaultNamespace;
          defaultText = literalExpression "config.services.vpnConfinement.defaultNamespace";
          description = "Confinement namespace of this container.";
        };
      };
      config = mkIf (cfg.enable && config.vpn.enable && cfg.namespaces ? ${name}) {
        networks = [ (names.containerNetwork name) ];
        volumes = sandbox.containerVolumes name cfg.namespaces.${name};
      };
    };
in
{
  options.virtualisation.oci-containers.containers = mkOption {
    type = types.attrsOf (types.submodule container);
  };

  config = mkIf cfg.enable {
    systemd.services = lib.mapAttrs' (
      _: container:
      let
        name = container.vpn.namespace;
        ns = cfg.namespaces.${name};
        units = [
          "${names.netnsUnit name}.service"
          "${names.wireguardUnit ns}.service"
        ];
      in
      lib.nameValuePair container.serviceName {
        after = units ++ names.tunnelReady config.systemd.targets ns;
        bindsTo = units;
      }
    ) confined;
  };
}
