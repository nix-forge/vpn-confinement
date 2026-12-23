# What every process that the module confines gets: the private /run, the
# namespace's resolver files and its address families. units.nix applies it to
# services, run.nix to single commands, and proxies.nix the IPC part to proxies.
{
  lib,
  pkgs,
  systemd,
}:
let
  names = import ./names.nix { inherit lib; };

  # NixOS loads NSS modules only through nscd, which confined services cannot
  # reach. LD_LIBRARY_PATH names this directory, so nss-systemd resolves
  # DynamicUser and userdb names in-process without host DNS.
  nssSystemd = pkgs.linkFarm "vpn-confinement-nss-systemd" {
    "lib/libnss_systemd.so.2" = "${systemd}/lib/libnss_systemd.so.2";
  };

  # passwd and group also use nss-systemd; hosts never leave files and the
  # namespace resolv.conf.
  nsswitchConf = pkgs.writeText "vpn-confinement-nsswitch.conf" ''
    passwd: files systemd
    group: files systemd
    shadow: files
    hosts: files myhostname dns
    networks: files
    protocols: files
    services: files
    ethers: files
    rpc: files
  '';
in
rec {
  libraryPath = "${nssSystemd}/lib";

  addressFamilies =
    ns:
    [
      "AF_UNIX"
      "AF_INET"
    ]
    ++ lib.optional (ns.ipv6.mode == "tunnel") "AF_INET6";

  # One file per namespace: services bind it and the doctor compares it.
  resolvConf =
    name: ns:
    if ns.wireguard.configFile != null then
      (names.configFileOutputs name).resolvConf
    else
      "${pkgs.writeText "vpn-confinement-${name}.resolv.conf" ''
        ${lib.concatMapStringsSep "\n" (server: "nameserver ${server}") ns.dns.servers}
        ${lib.optionalString (ns.dns.search != [ ]) "search ${lib.concatStringsSep " " ns.dns.search}"}
        options edns0
      ''}";

  # The host IPC masks and the namespace's resolver files.
  # systemd-resolved replaces its files by rename, which would detach a bind
  # mount on them. The private /run keeps the namespace files in place, also
  # where /etc/resolv.conf links into it.
  mounts =
    name: ns:
    let
      ipc = ipcMasks ns.dns.allowHostResolverIPC;
    in
    ipc
    // {
      BindReadOnlyPaths =
        ipc.BindReadOnlyPaths
        ++ map (target: "${resolvConf name ns}:${target}") [
          "/etc/resolv.conf"
          "/run/systemd/resolve/stub-resolv.conf"
          "/run/systemd/resolve/resolv.conf"
        ]
        ++ [ "${nsswitchConf}:/etc/nsswitch.conf" ];
    };

  # The same for a container. Podman would write the host's address into
  # /etc/hosts, as host.containers.internal.
  containerVolumes = name: ns: [
    "${resolvConf name ns}:/etc/resolv.conf:ro"
    "${pkgs.writeText "vpn-confinement-hosts" ''
      127.0.0.1 localhost
      ::1 localhost
    ''}:/etc/hosts:ro"
  ];

  # /run holds host IPC: the service manager and the other systemd daemons,
  # the system bus, nscd, user managers, container engines and network
  # managers. Units get an empty read-only /run with only the paths listed
  # here bound back, plus what systemd adds itself (RuntimeDirectory and
  # /run/credentials). A mask on a host path is not enough: when the host
  # deletes the masked file or directory, as nscd does on every restart, the
  # kernel detaches the mask in every mount namespace and the recreated
  # socket becomes reachable. The private /run is a separate mount that host
  # changes never remove. Bind sources come from the host's view.
  ipcMasks = allowResolverIPC: {
    TemporaryFileSystem = [ "/run:ro" ];
    BindReadOnlyPaths = [
      "-/run/systemd/journal/socket"
      "-/run/systemd/journal/stdout"
      "-/run/systemd/journal/dev-log" # target of /dev/log
      "-/run/systemd/notify"
      "-/run/systemd/system" # sd_booted()
      "-/run/systemd/userdb/io.systemd.DynamicUser" # nss-systemd
      # Links into the Nix store, no sockets: system paths and GPU drivers.
      "-/run/current-system"
      "-/run/opengl-driver"
      "-/run/opengl-driver-32"
    ]
    ++ lib.optionals allowResolverIPC [
      "-/run/systemd/resolve/io.systemd.Resolve"
      "-/run/nscd"
      "-/run/dbus"
    ];
    # Host sockets and state outside /run. These masks cover directories
    # that persist, not files the host deletes and recreates.
    InaccessiblePaths = [
      # Host network identity: addresses, leases and link state.
      "-/var/lib/NetworkManager"
      "-/var/lib/dhcpcd"
      # Incus and LXD daemon sockets start workloads with the host network.
      "-/var/lib/incus"
      "-/var/lib/lxd"
      # Nix daemon: fetches and builds use the host network.
      "-/nix/var/nix/daemon-socket"
      "-/nix/var/nix/gc-socket"
      "-/nix/var/determinate"
    ];
  };
}
