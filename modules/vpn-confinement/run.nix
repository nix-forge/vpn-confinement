# vpn-confinement-run: one command in a namespace, with the network, resolver
# and host IPC sandbox that confined services get.
{
  lib,
  config,
  pkgs,
  ...
}:
let
  cfg = config.services.vpnConfinement;
  vpnLib = import ./lib.nix { inherit lib; };
  namespaces = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;

  properties =
    name: ns:
    let
      netns = "vpn-confinement-netns@${name}.service";
    in
    vpnLib.serviceSandbox pkgs name ns
    // {
      NetworkNamespacePath = "/run/netns/${name}";
      BindsTo = netns;
      After = netns;
      # A user of its own: the caller's could reach host processes and the
      # user manager, and root is not confined.
      DynamicUser = true;
      CapabilityBoundingSet = "";
      ProtectHome = true;
      ProtectProc = "invisible";
      PrivatePIDs = true;
      PrivateDevices = true;
      RestrictNamespaces = true;
      RestrictAddressFamilies = lib.concatStringsSep " " (
        [
          "AF_UNIX"
          "AF_INET"
        ]
        ++ lib.optional (ns.ipv6.mode == "tunnel") "AF_INET6"
      );
      Environment = "LD_LIBRARY_PATH=${vpnLib.nssSystemd pkgs config.systemd.package}/lib";
      WorkingDirectory = "/";
    };
  arguments =
    values:
    lib.concatLists (
      lib.mapAttrsToList (
        key: value:
        map (item: "--property=${key}=${if item == true then "yes" else toString item}") (lib.toList value)
      ) values
    );

  command = pkgs.writeShellScriptBin "vpn-confinement-run" ''
    set -eu
    usage() {
      echo "usage: vpn-confinement-run NAMESPACE COMMAND [ARGUMENT]..." >&2
      echo "namespaces:" ${lib.escapeShellArgs (lib.attrNames namespaces)} >&2
      exit 2
    }
    [ "$#" -ge 2 ] || usage
    case "$1" in
    ${lib.concatStrings (
      lib.mapAttrsToList (name: ns: ''
        ${lib.escapeShellArg name}) properties=(${lib.escapeShellArgs (arguments (properties name ns))}) ;;
      '') namespaces
    )}
      *) usage ;;
    esac
    shift
    if [ "$(${lib.getExe' pkgs.coreutils "id"} -u)" != 0 ]; then
      echo "vpn-confinement-run: must run as root, for example with sudo" >&2
      exit 1
    fi
    program=$(type -P -- "$1") || {
      echo "vpn-confinement-run: $1: command not found" >&2
      exit 127
    }
    program=$(${lib.getExe' pkgs.coreutils "realpath"} -s -- "$program")
    shift
    terminal=--pipe
    if [ -t 0 ] && [ -t 1 ]; then terminal=--pty; fi
    exec ${lib.getExe' config.systemd.package "systemd-run"} --quiet --collect --wait "$terminal" \
      --expand-environment=no \
      "''${properties[@]}" --setenv=PATH="$PATH" --setenv=TERM="''${TERM:-dumb}" -- "$program" "$@"
  '';
in
{
  config = lib.mkIf (cfg.enable && namespaces != { }) { environment.systemPackages = [ command ]; };
}
