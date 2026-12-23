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
  names = import ./names.nix { inherit lib; };
  sandbox = import ./sandbox.nix {
    inherit lib pkgs;
    systemd = config.systemd.package;
  };
  namespaces = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;

  properties =
    name: ns:
    let
      units = [
        "${names.netnsUnit name}.service"
        "${names.wireguardUnit ns}.service"
      ];
    in
    sandbox.mounts name ns
    // {
      NetworkNamespacePath = names.netnsPath name;
      # Starts the tunnel if it is down, and ends the command with it.
      BindsTo = units;
      # systemd-run unescapes these values, and peer units have \x2b for "+" in
      # their names.
      After = map (lib.replaceStrings [ "\\" ] [ "\\\\" ]) (
        lib.unique (units ++ names.tunnelReady config.systemd.targets ns)
      );
      # A user of its own: the caller's could reach host processes and the
      # user manager, and root is not confined.
      DynamicUser = true;
      CapabilityBoundingSet = "";
      ProtectHome = true;
      ProtectProc = "invisible";
      PrivatePIDs = true;
      PrivateDevices = true;
      RestrictNamespaces = true;
      RestrictAddressFamilies = sandbox.addressFamilies ns;
      Environment = "LD_LIBRARY_PATH=${sandbox.libraryPath}";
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
    fail() {
      echo "vpn-confinement-run: $2" >&2
      exit "$1"
    }
    known=${lib.escapeShellArg (lib.concatStringsSep ", " (lib.attrNames namespaces))}
    [ "$#" -ge 2 ] || {
      echo "usage: vpn-confinement-run NAMESPACE COMMAND [ARGUMENT]..." >&2
      echo "namespaces: $known" >&2
      exit 2
    }
    case "$1" in
    ${lib.concatStrings (
      lib.mapAttrsToList (name: ns: ''
        ${lib.escapeShellArg name}) properties=(${lib.escapeShellArgs (arguments (properties name ns))}) ;;
      '') namespaces
    )}
      *) fail 2 "unknown namespace $1; choose one of: $known" ;;
    esac
    shift
    [ "$(${lib.getExe' pkgs.coreutils "id"} -u)" = 0 ] || fail 1 "must run as root, for example with sudo"
    program=$(type -P -- "$1") || fail 127 "$1: command not found"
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
