# nftables rulesets. Each file replaces its table in one transaction.
{
  lib,
  pkgs ? null,
}:
let
  inherit (lib) concatStringsSep optional optionals;
  vpnLib = import ./lib.nix { inherit lib; };

  set = values: "{ ${lib.concatMapStringsSep ", " toString (lib.unique values)} }";
  lines = values: concatStringsSep "\n    " (builtins.filter (line: line != "") values);
  table = name: body: ''
    destroy table inet ${name}
    table inet ${name} {
      ${body}
    }
  '';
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
      published = ns.publishToHost.tcp;
      dns = vpnLib.splitFamilies ns.dns.servers;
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
      egress =
        optionals (ns.egress.allowEssentialIcmp && allowedCidrs != [ ]) (
          optional (cidrs.ipv4 != [ ])
            "${out} ip daddr @allowed_ipv4 icmp type { destination-unreachable, time-exceeded, parameter-problem } accept"
          ++
            optional (cidrs.ipv6 != [ ])
              "${out} ip6 daddr @allowed_ipv6 icmpv6 type { destination-unreachable, packet-too-big, time-exceeded, parameter-problem } accept"
        )
        ++ optionals (allowedTcpPorts != [ ]) (toAllowed "tcp dport ${set allowedTcpPorts}")
        ++ optionals (allowedUdpPorts != [ ]) (toAllowed "udp dport ${set allowedUdpPorts}")
        ++ optionals (allowedCidrs != [ ] && allowedTcpPorts == [ ] && allowedUdpPorts == [ ]) (
          toAllowed ""
        );
      ipv6Drop = optional (!ipv6) "meta nfproto ipv6 drop";
    in
    table "vpnc" ''
      ${lib.optionalString allowList (
        intervalSet "allowed_ipv4" "ipv4_addr" cidrs.ipv4
        + lib.optionalString ipv6 (intervalSet "allowed_ipv6" "ipv6_addr" cidrs.ipv6)
      )}
        chain input {
          type filter hook input priority filter; policy drop;
          ${lines (
            [
              ''iifname "lo" accept''
              "ct state invalid drop"
            ]
            ++ ipv6Drop
            ++ [ ''iifname "${wg}" ct state established,related accept'' ]
            ++
              optional (link.enable && published != [ ])
                ''iifname "${link.nsInterface}" ip saddr ${link.hostAddressIPv4} tcp dport ${set published} accept''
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
            [
              ''oifname "lo" accept''
              "ct state invalid drop"
            ]
            ++ ipv6Drop
            ++ [ "${out} ct state established,related accept" ]
            ++
              optional (link.enable && published != [ ])
                ''oifname "${link.nsInterface}" ip daddr ${link.hostAddressIPv4} tcp sport ${set published} ct direction reply ct state established accept''
            ++ optionals strictDns (
              optional (
                dns.ipv4 != [ ]
              ) "${out} ip daddr ${set dns.ipv4} meta l4proto { tcp, udp } th dport 53 accept"
              ++ optional (
                ipv6 && dns.ipv6 != [ ]
              ) "${out} ip6 daddr ${set dns.ipv6} meta l4proto { tcp, udp } th dport 53 accept"
              ++ [
                "${out} meta l4proto { tcp, udp } th dport { 53, 853, 5353, 5355 } drop"
              ]
            )
            ++ (if allowList then egress else [ "${out} accept" ])
          )}
        }
    '';

  # Host namespace: only locally originated host traffic may use the host
  # link. Forwarded traffic (containers, VMs, routed peers) is dropped.
  hostLinkRules = name: ns: ''
    ${table (vpnLib.hostLinkTableName name) ''
      chain forward {
          type filter hook forward priority filter - 1; policy accept;
          iifname "${ns.derived.hostLink.hostInterface}" drop
          oifname "${ns.derived.hostLink.hostInterface}" drop
        }
    ''}
  '';

  endpointRules =
    name: ns: wgConfig:
    let
      mark = toString ns.wireguard.endpointPinning.fwMark;
      endpoints = builtins.filter (endpoint: endpoint != null) (
        map (peer: if peer.endpoint or null == null then null else vpnLib.parseEndpoint peer.endpoint) (
          wgConfig.peers or [ ]
        )
      );
    in
    table (vpnLib.endpointTableName name) ''
      chain output {
          type filter hook output priority filter; policy accept;
          ${lines (
            map (
              endpoint:
              "meta mark ${mark} ${endpoint.family} daddr ${endpoint.address} udp dport ${toString endpoint.port} counter accept"
            ) (builtins.filter (endpoint: endpoint.family != "dns") endpoints)
            ++ [ "meta mark ${mark} meta l4proto udp counter drop" ]
          )}
        }
    '';

  # A loadable ruleset plus a snapshot of the loaded table for the doctor.
  # A configuration change chooses a different snapshot name, so stale
  # snapshots cannot match.
  policy =
    name: kind: tableName: rules:
    let
      runtimeDirectory = "vpn-confinement-${name}-${kind}";
      snapshot = "/run/${runtimeDirectory}/${builtins.hashString "sha256" rules}.json";
    in
    {
      inherit rules runtimeDirectory snapshot;
      table = tableName;
      file = pkgs.writeText "vpn-confinement-${name}-${kind}.nft" rules;
      capture = ''
        ${pkgs.nftables}/bin/nft --json --stateless list table inet ${tableName} > ${snapshot}.tmp
        ${pkgs.coreutils}/bin/mv ${snapshot}.tmp ${snapshot}
      '';
    };
in
{
  inherit namespaceRules hostLinkRules endpointRules;
  namespace = name: ns: policy name "namespace" "vpnc" (namespaceRules ns);
  endpoint =
    name: ns: wgConfig:
    policy name "endpoint" (vpnLib.endpointTableName name) (endpointRules name ns wgConfig);
  hostLink = name: ns: pkgs.writeText "vpn-confinement-${name}-host-link.nft" (hostLinkRules name ns);
}
