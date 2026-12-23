# nftables rulesets. Each file replaces its table in one transaction.
{ lib, pkgs }:
let
  inherit (lib) concatStringsSep optional optionals;
  vpnLib = import ./lib.nix { inherit lib; };

  set = values: "{ ${lib.concatMapStringsSep ", " toString (lib.unique values)} }";
  lines = values: concatStringsSep "\n    " (lib.remove "" values);
  # add then delete clears an existing table on every kernel (destroy
  # needs Linux 6.3).
  table = name: body: include: ''
    add table inet ${name}
    delete table inet ${name}
    table inet ${name} {
      ${body}
    }
    ${lib.optionalString (include != null) "include \"${include}\""}
  '';
  # With wireguard.configFile, addresses are known only at run time. The rules
  # then use sets, and the file includes the elements that config-file.nix
  # wrote. Loading stays one transaction, and fails if they are missing.
  runtimeFile =
    name: ns: file:
    if ns.wireguard.configFile == null then null else "${vpnLib.configDirectory name}/${file}";
  emptySets =
    prefix: type:
    lines [
      "set ${prefix}_ipv4 { type ipv4_addr${type}; }"
      "set ${prefix}_ipv6 { type ipv6_addr${type}; }"
    ];
  intervalSet =
    name: type: values:
    lib.optionalString (values != [ ]) ''
      set ${name} {
        type ${type}; flags interval; auto-merge;
        elements = ${set values};
      }
    '';

  namespaceRules =
    ns:
    let
      wg = ns.wireguard.interface;
      out = ''oifname "${wg}"'';
      ipv6 = ns.ipv6.mode == "tunnel";
      link = ns.derived.hostLink;
      # One rule per protocol with published ports.
      perPublished =
        rule:
        optionals link.enable (
          lib.concatMap
            (
              protocol:
              let
                ports = ns.publishToHost.${protocol};
              in
              optional (ports != [ ]) (rule protocol (set ports))
            )
            [
              "tcp"
              "udp"
            ]
        );
      # The first datagram of a UDP flow decides who opened it. One forged with
      # the host's address (CAP_NET_RAW over loopback, or a tunnel peer) would
      # turn traffic to any host port into a reply, so that address is valid
      # only as a source on the host link.
      forgedHost =
        match:
        optional (
          link.enable && ns.publishToHost.udp != [ ]
        ) "${match}ip saddr ${link.hostAddressIPv4} drop";
      dns = vpnLib.splitFamilies ns.dns.servers;
      fromFile = ns.wireguard.configFile != null;
      resolvers =
        family: servers:
        if fromFile then
          "@dns_${family}"
        else if servers != [ ] then
          set servers
        else
          null;
      resolvers4 = resolvers "ipv4" dns.ipv4;
      resolvers6 = resolvers "ipv6" dns.ipv6;
      strictDns = ns.dns.mode == "strict";
      allowList = ns.egress.mode == "allowList";
      inherit (ns.egress) allowedCidrs allowedTcpPorts allowedUdpPorts;
      cidrs = vpnLib.splitFamilies allowedCidrs;
      # One rule per destination family, or one unrestricted rule without CIDRs.
      toAllowed =
        match:
        if allowedCidrs == [ ] then
          [ "${out} ${match} accept" ]
        else
          optional (cidrs.ipv4 != [ ]) "${out} ip daddr @allowed_ipv4 ${match} accept"
          ++ optional (cidrs.ipv6 != [ ]) "${out} ip6 daddr @allowed_ipv6 ${match} accept";
      # ICMP errors for allowed flows are related and accepted above.
      egress =
        optionals (allowedTcpPorts != [ ]) (toAllowed "tcp dport ${set allowedTcpPorts}")
        ++ optionals (allowedUdpPorts != [ ]) (toAllowed "udp dport ${set allowedUdpPorts}")
        ++ optionals (allowedCidrs != [ ] && allowedTcpPorts == [ ] && allowedUdpPorts == [ ]) (
          toAllowed ""
        );
      ipv6Drop = optional (!ipv6) "meta nfproto ipv6 drop";
    in
    ''
      ${lib.optionalString fromFile (emptySets "dns" "")}
      ${lib.optionalString allowList (
        intervalSet "allowed_ipv4" "ipv4_addr" cidrs.ipv4
        + lib.optionalString ipv6 (intervalSet "allowed_ipv6" "ipv6_addr" cidrs.ipv6)
      )}
        chain input {
          type filter hook input priority filter; policy drop;
          ${lines (
            forgedHost ''iifname != "${link.nsInterface}" ''
            ++ [
              ''iifname "lo" accept''
              "ct state invalid drop"
            ]
            ++ ipv6Drop
            ++ [ ''iifname "${wg}" ct state established,related accept'' ]
            ++ perPublished (
              protocol: ports:
              ''iifname "${link.nsInterface}" ip saddr ${link.hostAddressIPv4} ${protocol} dport ${ports} accept''
            )
            ++ optional (
              ns.ingress.fromTunnel.tcp != [ ]
            ) ''iifname "${wg}" tcp dport ${set ns.ingress.fromTunnel.tcp} accept''
            ++ optional (
              ns.ingress.fromTunnel.udp != [ ]
            ) ''iifname "${wg}" udp dport ${set ns.ingress.fromTunnel.udp} accept''
          )}
        }

        chain forward {
          type filter hook forward priority filter; policy drop;
        }

        chain output {
          type filter hook output priority filter; policy drop;
          ${lines (
            forgedHost ""
            ++ [
              ''oifname "lo" accept''
              "ct state invalid drop"
            ]
            ++ ipv6Drop
            ++ [ "${out} ct state established,related accept" ]
            # Answers only: a flow the namespace opens is never a reply.
            ++ perPublished (
              protocol: ports:
              ''oifname "${link.nsInterface}" ip daddr ${link.hostAddressIPv4} ${protocol} sport ${ports} ct direction reply ct state established accept''
            )
            # The configured resolvers stay reachable in every mode.
            ++ optional (
              resolvers4 != null
            ) "${out} ip daddr ${resolvers4} meta l4proto { tcp, udp } th dport 53 accept"
            ++ optional (
              ipv6 && resolvers6 != null
            ) "${out} ip6 daddr ${resolvers6} meta l4proto { tcp, udp } th dport 53 accept"
            ++ optional strictDns "${out} meta l4proto { tcp, udp } th dport { 53, 853, 5353, 5355 } drop"
            ++ (if allowList then egress else [ "${out} accept" ])
          )}
        }
    '';

  # Host namespace: only locally originated host traffic may use the host
  # link. Forwarded traffic (containers, VMs, routed peers) is dropped.
  hostLinkRules = ns: ''
    chain forward {
        type filter hook forward priority filter - 1; policy accept;
        iifname "${ns.derived.hostLink.hostInterface}" drop
        oifname "${ns.derived.hostLink.hostInterface}" drop
      }
  '';

  endpointRules =
    ns: wgConfig:
    let
      mark = toString ns.wireguard.endpointPinning.fwMark;
      endpoints = lib.remove null (
        map (peer: lib.mapNullable vpnLib.parseEndpoint (peer.endpoint or null)) (wgConfig.peers or [ ])
      );
    in
    ''
      ${lib.optionalString (ns.wireguard.configFile != null) (emptySets "endpoints" " . inet_service")}
      chain output {
          type filter hook output priority filter; policy accept;
          ${lines (
            (
              if ns.wireguard.configFile != null then
                [
                  "meta mark ${mark} ip daddr . udp dport @endpoints_ipv4 counter accept"
                  "meta mark ${mark} ip6 daddr . udp dport @endpoints_ipv6 counter accept"
                ]
              else
                map (
                  endpoint:
                  "meta mark ${mark} ${endpoint.family} daddr ${endpoint.address} udp dport ${toString endpoint.port} counter accept"
                ) (builtins.filter (endpoint: endpoint.family != "dns") endpoints)
            )
            ++ [ "meta mark ${mark} meta l4proto udp counter drop" ]
          )}
        }
    '';

  # The table name and a store file that replaces that table.
  policy = name: kind: tableName: body: include: {
    table = tableName;
    file = pkgs.writeText "vpn-confinement-${name}-${kind}.nft" (table tableName body include);
  };
in
{
  namespace =
    name: ns: policy name "namespace" "vpnc" (namespaceRules ns) (runtimeFile name ns "dns.nft");
  endpoint =
    name: ns: wgConfig:
    policy name "endpoint" (vpnLib.endpointTableName name) (endpointRules ns wgConfig) (
      runtimeFile name ns "endpoints.nft"
    );
  hostLink =
    name: ns: policy name "host-link" (vpnLib.hostLinkTableName name) (hostLinkRules ns) null;
}
