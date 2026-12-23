# nftables rulesets. Each file replaces its table in one transaction.
{ lib, pkgs }:
let
  inherit (lib) concatStringsSep optional optionals;
  addresses = import ./addresses.nix { inherit lib; };
  names = import ./names.nix { inherit lib; };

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
    name: ns: output:
    if ns.wireguard.configFile == null then null else (names.configFileOutputs name).${output};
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
      # One rule per protocol that has ports.
      perProtocol =
        ports: rule:
        lib.concatMap
          (protocol: optional (ports.${protocol} != [ ]) (rule protocol (set ports.${protocol})))
          [
            "tcp"
            "udp"
          ];
      published = rule: optionals link.enable (perProtocol ns.publishToHost rule);
      # A packet of an open connection gets a free pass only in the direction of
      # the answers. The side that opened it is checked against the rules every
      # time, so a new policy also applies to open connections.
      answers = "ct direction reply ct state established";
      # The first packet of a flow decides who opened it. One forged with the
      # host's address (CAP_NET_RAW over loopback, or a tunnel peer) would turn
      # traffic to any host port into an answer, so that address is valid only
      # as a source on the host link.
      forgedHost = match: optional link.enable "${match}ip saddr ${link.hostAddressIPv4} drop";
      dns = addresses.splitFamilies ns.dns.servers;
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
      forwarding = ns.portForwarding.enable;
      inherit (ns.egress) allowedCidrs allowedTcpPorts allowedUdpPorts;
      cidrs = addresses.splitFamilies allowedCidrs;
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
      ${lib.optionalString forwarding ''
        set ${names.forwardedPortsSet} { type inet_service; flags timeout; }
      ''}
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
            ++ [
              ''iifname "${wg}" ct state related accept''
              ''iifname "${wg}" ${answers} accept''
            ]
            ++ published (
              protocol: ports:
              ''iifname "${link.nsInterface}" ip saddr ${link.hostAddressIPv4} ${protocol} dport ${ports} accept''
            )
            ++ perProtocol ns.ingress.fromTunnel (
              protocol: ports: ''iifname "${wg}" ${protocol} dport ${ports} accept''
            )
            ++ optional forwarding ''iifname "${wg}" meta l4proto { tcp, udp } th dport @${names.forwardedPortsSet} accept''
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
              # Both ends must be here. A packet on loopback from or to another
              # address would open a flow with it that the rules below forbid.
              ''oifname "lo" fib saddr type local fib daddr type { local, broadcast, multicast } accept''
              "ct state invalid drop"
            ]
            ++ ipv6Drop
            # Only open ports answer. A flow that the namespace opens is never
            # an answer.
            ++ published (
              protocol: ports:
              ''oifname "${link.nsInterface}" ip daddr ${link.hostAddressIPv4} ${protocol} sport ${ports} ${answers} accept''
            )
            ++ [ "${out} ct state related accept" ]
            ++ perProtocol ns.ingress.fromTunnel (
              protocol: ports: "${out} ${protocol} sport ${ports} ${answers} accept"
            )
            ++ optional forwarding "${out} meta l4proto { tcp, udp } th sport @${names.forwardedPortsSet} ${answers} accept"
            ++ [ "${out} ct direction reply drop" ]
            # NAT-PMP, for the port-forwarding unit.
            ++ optional forwarding "${out} ip daddr ${ns.portForwarding.gateway} udp dport 5351 accept"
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
        map (peer: lib.mapNullable addresses.parseEndpoint (peer.endpoint or null)) (wgConfig.peers or [ ])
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

  # A table's name, and a store file that replaces that table.
  policy = name: kind: tableName: body: include: {
    name = tableName;
    file = "${pkgs.writeText "vpn-confinement-${name}-${kind}.nft" (table tableName body include)}";
  };
in
{
  namespace =
    name: ns:
    policy name "namespace" names.namespaceTable (namespaceRules ns) (
      runtimeFile name ns "dnsElements"
    );
  endpointPinning =
    name: ns: wgConfig:
    policy name "endpoint-pinning" (names.endpointPinningTable name) (endpointRules ns wgConfig) (
      runtimeFile name ns "endpointElements"
    );
  hostLink = name: ns: policy name "host-link" (names.hostLinkTable name) (hostLinkRules ns) null;
}
