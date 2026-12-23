# Parsing of addresses, domains and WireGuard endpoints.
{ lib }:
let
  inherit (lib)
    all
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
  inherit (builtins) match;

  decimal = max: value: match "0|[1-9][0-9]{0,4}" value != null && toInt value <= max;
in
rec {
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

  # Addresses that the Internet does not route (RFC 1918, RFC 4193).
  isPrivate =
    value:
    (isIpv4 value && match "(10|192[.]168|172[.](1[6-9]|2[0-9]|3[01]))[.].*" value != null)
    || (isIpv6 value && match "[Ff][CcDd][0-9A-Fa-f]{2}:.*" value != null);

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

  isLiteralEndpoint =
    value:
    lib.elem ((parseEndpoint value).family or null) [
      "ip"
      "ip6"
    ];

  # Addresses and CIDRs by family.
  splitFamilies = values: {
    ipv4 = builtins.filter (value: isIpv4 (elemAt (splitString "/" value) 0)) values;
    ipv6 = builtins.filter (value: isIpv6 (elemAt (splitString "/" value) 0)) values;
  };

  # The two usable addresses of a host-link /30.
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
}
