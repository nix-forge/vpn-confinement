# vpn-confinement-run: one command in a namespace, with the network, resolver
# and host IPC sandbox that confined services get. With --desktop, a graphical
# program of the user who calls it.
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
  inherit (lib.genAttrs [ "id" "mktemp" "realpath" "rm" "rmdir" "stat" ] (lib.getExe' pkgs.coreutils))
    id
    mktemp
    realpath
    rm
    rmdir
    stat
    ;
  mount = lib.getExe' pkgs.util-linux "mount";
  umount = lib.getExe' pkgs.util-linux "umount";
  systemctl = lib.getExe' config.systemd.package "systemctl";

  common =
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
      # The command is process 1 of its own PID namespace, which ignores SIGTERM
      # unless it handles it.
      TimeoutStopSec = 5;
      CapabilityBoundingSet = "";
      ProtectHome = true;
      ProtectProc = "invisible";
      PrivatePIDs = true;
      RestrictAddressFamilies = sandbox.addressFamilies ns;
      Environment = "LD_LIBRARY_PATH=${sandbox.libraryPath}";
    };

  command = {
    # A user of its own: the caller's could reach host processes and the
    # user manager, and root is not confined.
    DynamicUser = true;
    PrivateDevices = true;
    RestrictNamespaces = true;
    WorkingDirectory = "/";
  };

  # A desktop program runs as the caller, or it could not use the display. What
  # else that user may reach stays hidden: files, processes, the session bus and
  # the user manager. The script adds the sockets of the session and a home.
  desktop = {
    NoNewPrivileges = true;
    ProtectSystem = "strict";
    RestrictSUIDSGID = true;
    PrivateTmp = true;
    PrivateIPC = true;
    ProtectControlGroups = true;
    ProtectKernelLogs = true;
    ProtectKernelModules = true;
    ProtectKernelTunables = true;
    # Browsers sandbox their own processes with namespaces, so these stay
    # allowed. A nested one cannot undo the mounts, nor join another network.
    RestrictNamespaces = false;
    # The GPU, and shared memory apart from that of other programs.
    DevicePolicy = "closed";
    DeviceAllow = [
      "char-drm rw"
      "char-nvidia rw"
      "char-nvidia-frontend rw"
      "char-nvidia-uvm rw"
      "char-nvidiactl rw"
    ];
  };

  arguments =
    values:
    lib.concatLists (
      lib.mapAttrsToList (
        key: value:
        map (
          item: "--property=${key}=${if builtins.isBool item then lib.boolToYesNo item else toString item}"
        ) (lib.toList value)
      ) values
    );
  desktopArguments =
    name: ns:
    arguments (
      common name ns
      // desktop
      // {
        TemporaryFileSystem = (common name ns).TemporaryFileSystem ++ [ "/dev/shm:mode=1777" ];
        # The user's other terminals.
        InaccessiblePaths = (common name ns).InaccessiblePaths ++ [ "/dev/pts" ];
      }
    );

  script = pkgs.writeShellScriptBin "vpn-confinement-run" ''
    set -eu
    fail() {
      echo "vpn-confinement-run: $2" >&2
      exit "$1"
    }
    known=${lib.escapeShellArg (lib.concatStringsSep ", " (lib.attrNames namespaces))}
    desktop=
    if [ "''${1-}" = --desktop ]; then
      desktop=1
      shift
    fi
    [ "$#" -ge 2 ] || {
      echo "usage: vpn-confinement-run [--desktop] NAMESPACE COMMAND [ARGUMENT]..." >&2
      echo "namespaces: $known" >&2
      exit 2
    }
    namespace=$1
    # No namespace name has a colon.
    case "''${desktop:+desktop:}$namespace" in
    ${lib.concatStrings (
      lib.mapAttrsToList (name: ns: ''
        ${lib.escapeShellArg name}) properties=(${
          lib.escapeShellArgs (arguments (common name ns // command))
        }) ;;
        ${lib.escapeShellArg "desktop:${name}"}) ${
          if ns.securityProfile == "highAssurance" then
            ''fail 2 "namespace ${name} has the highAssurance profile, which rejects --desktop"''
          else
            "properties=(${lib.escapeShellArgs (desktopArguments name ns)})"
        } ;;
      '') namespaces
    )}
      *) fail 2 "unknown namespace $namespace; choose one of: $known" ;;
    esac
    shift
    [ "$(${id} -u)" = 0 ] || fail 1 "must run as root, for example with sudo"
    program=$(type -P -- "$1") || fail 127 "$1: command not found"
    # A profile in the home directory is a link into the store.
    program=$(${realpath} -- "''${program%/*}")/''${program##*/}
    shift

    if [ -n "$desktop" ]; then
      uid=''${SUDO_UID:-''${PKEXEC_UID:-}}
      if [ -z "$uid" ] && [ -n "''${DOAS_USER:-}" ]; then uid=$(${id} -u -- "$DOAS_USER"); fi
      case "$uid" in
      "" | 0) fail 1 "--desktop runs a program as you: call it with sudo from your own session" ;;
      esac
      IFS=: read -r user _ _ _ _ directory _ < <(${lib.getExe pkgs.getent} passwd "$uid") \
        || fail 1 "no user has the ID $uid"
      # ProtectHome hides /home, but a home can be elsewhere.
      if [ "$directory" != / ]; then properties+=("--property=InaccessiblePaths=-$directory"); fi

      # The user can replace what is in the session directory, also by a link to
      # a place that only root can enter. So root binds each socket here first,
      # and checks what it got.
      session=/run/user/$uid
      sockets=/run/vpn-confinement-desktop
      staging=$(${mktemp} -d /run/vpn-confinement-desktop-XXXXXX)
      clean() {
        for socket in "$staging"/*; do
          ${umount} "$socket" || true
          ${rm} -f "$socket" || true
        done
        ${rmdir} "$staging" || true
      } 2>/dev/null
      trap clean EXIT
      share() {
        : >"$staging/$1"
        ${mount} --bind "$2" "$staging/$1" 2>/dev/null || return 1
        if [ -S "$staging/$1" ] && [ "$(${stat} -c %u "$staging/$1")" = "$uid" ]; then
          properties+=("--property=BindReadOnlyPaths=$staging/$1:$sockets/$1")
        else
          ${umount} "$staging/$1"
          return 1
        fi
      }
      display=
      for socket in "$session/''${WAYLAND_DISPLAY:-wayland-0}" "$session"/wayland-*; do
        if [ -S "$socket" ] && share wayland "$socket"; then
          display=$socket
          break
        fi
      done
      [ -n "$display" ] || fail 1 "no Wayland session of $user found (X11 is not supported: its programs can control each other)"
      share pipewire "$session/pipewire-0" || true
      share pulse "$session/pulse/native" || true
      runtime=vpn-confinement-desktop-$uid-$$
      home=vpn-confinement-desktop/$namespace/$user
      properties+=(
        "--property=User=$user"
        "--property=RuntimeDirectory=$runtime" --property=RuntimeDirectoryMode=0700
        "--property=StateDirectory=$home" --property=StateDirectoryMode=0700
        "--property=WorkingDirectory=/var/lib/$home"
        "--setenv=HOME=/var/lib/$home"
        "--setenv=XDG_RUNTIME_DIR=/run/$runtime"
        "--setenv=WAYLAND_DISPLAY=$sockets/wayland"
        "--setenv=PIPEWIRE_REMOTE=$sockets/pipewire"
        "--setenv=PULSE_SERVER=unix:$sockets/pulse"
        --setenv=DBUS_SESSION_BUS_ADDRESS=disabled:
        --setenv=XDG_SESSION_TYPE=wayland
        --setenv=MOZ_ENABLE_WAYLAND=1
        --setenv=NIXOS_OZONE_WL=1
        "--setenv=XDG_DATA_DIRS=/etc/profiles/per-user/$user/share:/run/current-system/sw/share"
        --setenv=LOCALE_ARCHIVE=/run/current-system/sw/lib/locale/locale-archive
      )
      if [ -n "''${LANG:-}" ]; then properties+=("--setenv=LANG=$LANG"); fi
    fi

    terminal=--pipe
    if [ -t 0 ] && [ -t 1 ]; then terminal=--pty; fi
    unit=vpn-confinement-run-$$-$EPOCHSECONDS.service
    # The program is a child of systemd, which would keep it running.
    stop() {
      trap "" HUP INT TERM
      kill "$!" || true
      wait "$!" || true
      ${systemctl} stop "$unit" || true
      exit "$1"
    } 2>/dev/null
    # Bash runs a trap while it waits for a job, but not during a command.
    ${lib.getExe' config.systemd.package "systemd-run"} --quiet --collect --wait "$terminal" \
      --unit="$unit" --expand-environment=no \
      "''${properties[@]}" --setenv=PATH="$PATH" --setenv=TERM="''${TERM:-dumb}" -- "$program" "$@" <&0 &
    trap 'stop 129' HUP
    trap 'stop 130' INT
    trap 'stop 143' TERM
    wait "$!"
  '';
in
{
  config = lib.mkIf (cfg.enable && namespaces != { }) { environment.systemPackages = [ script ]; };
}
