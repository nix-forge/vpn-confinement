# Option types for values the module renders into firewall rules, unit
# settings and resolver files. A bad definition fails at its own location.
{ lib }:
let
  addresses = import ./addresses.nix { inherit lib; };
  names = import ./names.nix { inherit lib; };
  string =
    name: description: check:
    lib.mkOptionType {
      inherit name description;
      descriptionClass = "noun";
      check = value: builtins.isString value && check value;
      merge = lib.mergeEqualOption;
    };
  pattern =
    name: description: regex:
    string name description (value: builtins.match regex value != null);
in
{
  ip = string "ipAddress" "literal IPv4 or IPv6 address" addresses.isIp;
  ipv4 = string "ipv4Address" "literal IPv4 address" addresses.isIpv4;
  lanAddress =
    string "lanAddress"
      "literal private address (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 or fc00::/7)"
      addresses.isPrivate;
  cidr = string "cidr" "literal IPv4 or IPv6 address or CIDR" addresses.isCidr;
  domain = string "domain" "DNS domain name" addresses.isDomain;
  endpoint =
    string "wireguardEndpoint" "WireGuard endpoint (IPv4:port, [IPv6]:port or hostname:port)"
      (value: addresses.parseEndpoint value != null);
  ipv4Slash30 = string "ipv4Slash30" "IPv4 /30 network base, such as 169.254.10.0/30" (
    value:
    let
      parts = lib.splitString "/" value;
      octets = lib.splitString "." (builtins.head parts);
    in
    builtins.length parts == 2
    && builtins.elemAt parts 1 == "30"
    && addresses.isIpv4 (builtins.head parts)
    && lib.mod (lib.toInt (lib.last octets)) 4 == 0
  );
  namespaceName =
    pattern "namespaceName"
      "namespace name (1-64 characters of [A-Za-z0-9_.-], alphanumeric at both ends)"
      names.namespaceNamePattern;
  interfaceName =
    pattern "interfaceName"
      "interface name (1-15 characters of [A-Za-z0-9_.-], alphanumeric at both ends)"
      names.interfaceNamePattern;
  # A path literal is not a string: its type error explains the risk.
  secretFile =
    string "secretFile"
      "quoted absolute path (a Nix path literal such as ./wg.key copies the key into the world-readable Nix store)"
      (lib.hasPrefix "/");
  # A path the sandbox binds from the host's /run: plain components only,
  # so it cannot name another place or carry systemd syntax.
  runtimePath = string "runtimePath" "absolute path under /run/ without . or .. components" (
    value:
    builtins.match "/run(/[A-Za-z0-9_.@+-]+)+" value != null
    && !builtins.elem "." (lib.splitString "/" value)
    && !builtins.elem ".." (lib.splitString "/" value)
  );
  environmentVariable =
    pattern "environmentVariable" "environment variable name"
      "[A-Za-z_][A-Za-z0-9_]*";
  addressFamily = pattern "addressFamily" "address family name such as AF_NETLINK" "AF_[A-Z0-9]+";
  fwMark = lib.types.ints.between 1 4294967295;
}
