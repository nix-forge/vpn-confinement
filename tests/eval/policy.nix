# One evaluation that renders the namespace firewall for every combination of
# dns.mode, ipv6.mode, egress.mode and host publishing. check_policy.py then
# checks the rendered rules, and the kernel checks each file.
{
  lib,
  mkNamespace,
  mkService,
}:
let
  # Publishing combinations first: the stable names below need a host link.
  combos =
    let
      parts = lib.partition (combo: combo.publish) allCombos;
    in
    parts.right ++ parts.wrong;
  allCombos = lib.cartesianProduct {
    publish = [
      true
      false
    ];
    dns = [
      "strict"
      "compat"
    ];
    ipv6 = [
      "disable"
      "tunnel"
    ];
    egress = [
      "allowAllTunnel"
      "allowList"
    ];
  };

  # Names whose derived host-link subnet and endpoint fwMark must stay stable:
  # a downstream configuration may bind to the derived address.
  stable = [
    {
      name = "vpnapps";
      interface = "vpnapps";
      subnet = "169.254.202.92/30";
      mark = 3209228952;
    }
    {
      name = "vpn.apps";
      interface = "vpn.apps";
      subnet = "169.254.34.152/30";
      mark = 1967474855;
    }
    {
      name = "vpn-apps";
      interface = "vpn-apps";
      subnet = "169.254.218.232/30";
      mark = 458438331;
    }
    {
      name = "a";
      interface = "a";
      subnet = "169.254.4.72/30";
      mark = 3398926611;
    }
    {
      name = "long-namespace-generated-hostlink";
      interface = "wg-long";
      subnet = "169.254.14.20/30";
      mark = null;
    }
  ];

  namespaces = lib.imap0 (
    index: combo:
    let
      fixed = if index < builtins.length stable then builtins.elemAt stable index else null;
      name = if fixed != null then fixed.name else "m${lib.fixedWidthNumber 2 index}";
      tunnel6 = combo.ipv6 == "tunnel";
    in
    combo
    // {
      inherit index name fixed;
      interface = if fixed != null then fixed.interface else "wg-${name}";
      socketNamespace =
        if name == "m15" then
          "m14"
        else if name == "m13" then
          "uplink"
        else
          null;
      ns = {
        dns = {
          mode = combo.dns;
          servers = [ "10.64.0.1" ] ++ lib.optional tunnel6 "fd00::53";
        };
        ipv6.mode = combo.ipv6;
        wireguard.endpointPinning.enable = true;
        egress =
          if combo.egress == "allowList" then
            {
              mode = "allowList";
              allowedCidrs = [ "10.64.0.0/24" ] ++ lib.optional tunnel6 "fd00::/64";
              allowedTcpPorts = [ 443 ];
              allowedUdpPorts = lib.optional (lib.mod index 2 == 0) 123;
            }
          else
            {
              # Inactive in allowAllTunnel and must not reach the policy, even overlapping.
              mode = "allowAllTunnel";
              allowedTcpPorts = [ 443 ];
              allowedUdpPorts = [ 123 ];
              allowedCidrs = [
                "192.0.2.0/24"
                "192.0.2.0/25"
              ];
            };
        ingress.fromTunnel = {
          tcp = lib.optional combo.publish 51413;
          udp = lib.optional combo.publish 51413;
        };
        publishToHost.tcp = lib.optional combo.publish 8080;
      };
      wg = {
        ips = [ "10.64.0.2/32" ] ++ lib.optional tunnel6 "fd00::2/128";
        peers = [
          {
            publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
            endpoint = "192.0.2.${toString (index + 1)}:51820";
            allowedIPs = [ "0.0.0.0/0" ] ++ lib.optional tunnel6 "::/0";
          }
        ];
      };
    }
  ) combos;

  modules =
    lib.concatMap (spec: [
      (mkNamespace {
        inherit (spec) name interface wg;
        ns = spec.ns // {
          wireguard =
            spec.ns.wireguard
            // lib.optionalAttrs (spec.socketNamespace != null) { inherit (spec) socketNamespace; };
        };
      })
      (mkService "svc-${spec.name}" {
        vpn = {
          namespace = spec.name;
          restrictBind = spec.publish;
          hardeningProfile = if lib.mod spec.index 2 == 0 then "strict" else "baseline";
        };
      })
    ]) namespaces
    ++ [
      # Socket activation inside a namespace.
      (mkService "socket-echo" { vpn.namespace = "a"; })
      {
        systemd.sockets.socket-echo = {
          listenStreams = [ "0.0.0.0:18080" ];
          vpn = {
            enable = true;
            namespace = "a";
          };
        };
      }
    ];

  textOf = unit: [
    (unit.script or "")
    (unit.preStart or "")
    (unit.postStart or "")
    (unit.postStop or "")
    (toString (unit.serviceConfig.ExecStart or ""))
    (toString (unit.serviceConfig.ExecStartPre or ""))
    (toString (unit.serviceConfig.ExecStopPost or ""))
  ];

  tablesOf =
    unit:
    lib.unique (
      lib.concatMap (
        text:
        let
          found = builtins.split "table inet ([A-Za-z0-9_]+)" text;
        in
        lib.concatMap (part: if builtins.isList part then part else [ ]) found
      ) (textOf unit)
    );

  check =
    config:
    let
      cfg = config.services.vpnConfinement.namespaces;
      wgCfg = config.networking.wireguard.interfaces;
      pinTables = name: tablesOf config.systemd.services."vpn-confinement-endpoint-pinning@${name}";
    in
    lib.concatMap (
      fixed:
      lib.optional (cfg.${fixed.name}.derived.hostLink.subnetIPv4 != fixed.subnet)
        "derived host-link subnet of ${fixed.name} changed: ${
          toString cfg.${fixed.name}.derived.hostLink.subnetIPv4
        }, expected ${fixed.subnet}"
      ++
        lib.optional (fixed.mark != null && wgCfg.${fixed.interface}.fwMark != toString fixed.mark)
          "derived endpoint fwMark of ${fixed.interface} changed: ${toString wgCfg.${fixed.interface}.fwMark}"
    ) stable
    ++ lib.optional (
      pinTables "vpn.apps" == [ ]
      || lib.intersectLists (pinTables "vpn.apps") (pinTables "vpn-apps") != [ ]
    ) "endpoint-pinning tables of vpn.apps and vpn-apps are missing or collide"
    ++ lib.optional (
      (config.systemd.services."svc-a".serviceConfig.NetworkNamespacePath or null) != "/run/netns/a"
    ) "svc-a is not attached";
in
{
  batch = {
    inherit modules check;
    accepted = true;
  };

  manifest =
    config:
    map (
      spec:
      let
        ns = config.services.vpnConfinement.namespaces.${spec.name};
        netns = config.systemd.services."vpn-confinement-netns@${spec.name}";
      in
      {
        inherit (spec)
          name
          interface
          dns
          ipv6
          egress
          ;
        dnsServers = ns.dns.servers;
        publishToHost = ns.publishToHost.tcp;
        fromTunnel = ns.ingress.fromTunnel;
        nsInterface = ns.hostLink.nsIf;
        hostAddress = ns.derived.hostLink.hostAddressIPv4;
        unitText = textOf netns;
      }
    ) namespaces;
}
