# Pure helpers: address parsing, derived names and rendered resolver files.
{ lib }:
let
  inherit (lib)
    all
    concatMapStringsSep
    concatStringsSep
    elemAt
    hasInfix
    init
    last
    length
    removeSuffix
    splitString
    stringLength
    toInt
    ;
  inherit (builtins) hashString match substring;

  decimal = max: value: match "0|[1-9][0-9]{0,4}" value != null && toInt value <= max;
  sha = value: hashString "sha256" value;
  hashInt = value: lib.fromHexString (substring 0 8 (sha value));

  isIpv4 =
    value:
    let
      octets = splitString "." value;
    in
    length octets == 4
    && all (octet: match "0|[1-9][0-9]{0,2}" octet != null && toInt octet <= 255) octets;

  # lib.network.ipv6 validates the hextet structure. It accepts neither an
  # embedded IPv4 tail nor a prefix-free check, and it accepts over-long
  # hextets such as 00001, so those cases are handled here.
  isIpv6 =
    value:
    let
      parts = splitString ":" value;
      ipv4Tail = isIpv4 (last parts);
      hextets = if ipv4Tail then concatStringsSep ":" (init parts ++ [ "0:0" ]) else value;
    in
    hasInfix ":" value
    && match "[0-9A-Fa-f:]+" hextets != null
    && all (part: stringLength part <= 4) (splitString ":" hextets)
    && (builtins.tryEval (builtins.deepSeq (lib.network.ipv6.fromString hextets) true)).success;

  isIp = value: isIpv4 value || isIpv6 value;

  isCidr =
    value:
    let
      parts = splitString "/" value;
      address = elemAt parts 0;
      prefix = elemAt parts 1;
    in
    (length parts == 1 && isIp address)
    || (
      length parts == 2
      && ((isIpv4 address && decimal 32 prefix) || (isIpv6 address && decimal 128 prefix))
    );

  isDomain =
    value:
    let
      name = removeSuffix "." value;
    in
    stringLength name >= 1
    && stringLength name <= 253
    && all (label: match "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?" label != null) (
      splitString "." name
    );

  # Parses "IPv4:port", "[IPv6]:port" or "hostname:port".
  # Returns null for anything else.
  parseEndpoint =
    value:
    let
      bracketed = match "\\[(.+)]:([0-9]+)" value;
      plain = match "([^:]+):([0-9]+)" value;
      parts = if bracketed != null then bracketed else plain;
      address = elemAt parts 0;
      port = elemAt parts 1;
      family =
        if bracketed != null then
          (if isIpv6 address then "ip6" else null)
        else if isIpv4 address then
          "ip"
        else if isDomain address && match "[0-9.]+" address == null then
          "dns"
        else
          null;
    in
    if parts == null || family == null || port == "0" || !decimal 65535 port then
      null
    else
      {
        inherit address family;
        port = toInt port;
      };

  # A deterministic /30 in 169.254.0.0/16 that avoids the reserved first and
  # last /24 (RFC 3927) and the /30 that holds the 169.254.169.254 metadata
  # address. Unaffected names keep the subnet they had before.
  autoHostLinkSubnet =
    name:
    let
      index = lib.mod (hashInt name) 16384;
      third = index / 64;
      fourth = lib.mod index 64 * 4;
      reserved = third == 0 || third == 255 || (third == 169 && fourth == 252);
    in
    if reserved then
      autoHostLinkSubnet "${name}#"
    else
      "169.254.${toString third}.${toString fourth}/30";

  hostLinkAddresses =
    subnet:
    let
      octets = splitString "." (removeSuffix "/30" subnet);
      network = concatStringsSep "." (lib.take 3 octets);
      base = toInt (last octets);
    in
    {
      hostAddressIPv4 = "${network}.${toString (base + 1)}";
      nsAddressIPv4 = "${network}.${toString (base + 2)}";
    };

  hostLinkInterfaceName =
    role: name: "${if role == "host" then "vh-" else "vn-"}${substring 0 12 (sha "${role}:${name}")}";

  wireguardFwMark = interface: lib.mod (hashInt interface) 4294967294 + 1;
in
{
  inherit
    isIpv4
    isIpv6
    isIp
    isCidr
    isDomain
    parseEndpoint
    autoHostLinkSubnet
    hostLinkAddresses
    hostLinkInterfaceName
    wireguardFwMark
    ;

  namespaceNamePattern = "[A-Za-z0-9]([A-Za-z0-9_.-]{0,62}[A-Za-z0-9])?";
  interfaceNamePattern = "[A-Za-z0-9]([A-Za-z0-9_.-]{0,13}[A-Za-z0-9])?";

  isLiteralEndpoint =
    value:
    lib.elem ((parseEndpoint value).family or null) [
      "ip"
      "ip6"
    ];

  endpointTableName = name: "vpnc_endpoint_pin_${sha name}";
  hostLinkTableName = name: "vpnc_host_link_${sha name}";

  splitFamilies = values: {
    ipv4 = builtins.filter (value: isIpv4 (elemAt (splitString "/" value) 0)) values;
    ipv6 = builtins.filter (value: isIpv6 (elemAt (splitString "/" value) 0)) values;
  };

  # One file per namespace: units.nix binds it and the doctor compares it.
  resolvConf =
    pkgs: name: dns:
    pkgs.writeText "vpn-confinement-${name}.resolv.conf" ''
      ${concatMapStringsSep "\n" (server: "nameserver ${server}") dns.servers}
      ${lib.optionalString (dns.search != [ ]) "search ${concatStringsSep " " dns.search}"}
      options edns0
    '';

  # Host IPC masks for confined services and connectToHost proxies.
  # /run/systemd holds host IPC: the service manager, networkd and its
  # address reports, resolved, hostnamed, machined and more. Units get an
  # empty read-only /run/systemd with only the sockets listed here.
  ipcSandbox = allowResolverIPC: {
    TemporaryFileSystem = [ "/run/systemd:ro" ];
    BindReadOnlyPaths = [
      "-/run/systemd/journal/socket"
      "-/run/systemd/journal/stdout"
      "-/run/systemd/journal/dev-log" # target of /dev/log
      "-/run/systemd/notify"
      "-/run/systemd/system" # sd_booted()
      "-/run/systemd/userdb/io.systemd.DynamicUser" # nss-systemd
    ]
    ++ lib.optional allowResolverIPC "-/run/systemd/resolve/io.systemd.Resolve";
    # Known host sockets and state outside /run/systemd. Other host Unix
    # sockets stay reachable; a list cannot be complete.
    InaccessiblePaths = [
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
    ]
    # Host resolver IPC outside /run/systemd.
    ++ lib.optionals (!allowResolverIPC) [
      "-/run/nscd"
      "-/run/dbus"
      "-/var/run/dbus"
    ];
  };

  # NixOS loads NSS modules only through nscd, which confined services cannot
  # reach. units.nix puts this directory on LD_LIBRARY_PATH so nss-systemd
  # resolves DynamicUser and userdb names in-process without host DNS.
  nssSystemd =
    pkgs: systemd:
    pkgs.runCommand "vpn-confinement-nss-systemd" { } ''
      mkdir -p $out/lib
      ln -s ${systemd}/lib/libnss_systemd.so.2 $out/lib/
    '';

  # Confined services cannot reach nscd. passwd and group also use
  # nss-systemd, which units.nix makes loadable in-process; hosts never leave
  # files and the namespace resolv.conf.
  nsswitchConf = ''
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
}
