# One evaluation that renders the namespace firewall for every combination of
# dns.mode, ipv6.mode, egress.mode and host publishing. check-policy (tests/tools)
# then loads the rendered rules into a kernel and checks what it reports.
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
        else if name == "m12" then
          "init"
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
        portForwarding = {
          enable = lib.mod index 3 == 0;
          gateway = "10.2.0.1";
        };
        # Different ports per protocol, and namespaces that publish only one,
        # so a rule for the wrong protocol cannot pass.
        publishToHost = {
          tcp = lib.optional (combo.publish && lib.mod index 4 != 2) 8080;
          udp = lib.optional (combo.publish && lib.mod index 4 != 1) 53;
        };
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
          found = builtins.split "table inet ([A-Za-z0-9_.-]+)" text;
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
    # A peer at an address must not hold confined services until the network
    # is up.
    ++ lib.concatMap (
      unit:
      lib.optional (lib.elem "network-online.target"
        config.systemd.services.${unit}.after
      ) "${unit} waits for the network"
    ) (builtins.filter (lib.hasInfix "-peer-") (lib.attrNames config.systemd.services))
    # Kernels booted with ipv6.disable=1 have no IPv6 sysctls to write.
    ++ lib.optional (
      builtins.match "(.*)-d /proc/sys/net/ipv6(.*)disable_ipv6=1(.*)"
        config.systemd.services."vpn-confinement-netns@vpnapps".script == null
    ) "the IPv6 sysctls of vpnapps do not check that the kernel has IPv6"
    # m15 keeps its WireGuard socket in the managed namespace m14.
    ++ lib.optional (
      config.systemd.services."vpn-confinement-endpoint-pinning@m15".serviceConfig.NetworkNamespacePath
        or null != "/run/netns/m14"
      || !builtins.elem "vpn-confinement-netns@m14.service" config.systemd.services.wireguard-wg-m15.bindsTo
    ) "m15 does not pin and bind its WireGuard socket in namespace m14"
    # nixpkgs calls the host's namespace "init"; no path has that name.
    ++ lib.optional (
      config.systemd.services."vpn-confinement-endpoint-pinning@m12".serviceConfig ? NetworkNamespacePath
    ) "m12 does not pin its WireGuard socket in the host's namespace"
    # restrictBind allows exactly the declared ingress ports.
    ++ lib.concatMap (
      spec:
      let
        unit = config.systemd.services."svc-${spec.name}".serviceConfig;
        sorted = list: lib.sort lib.lessThan (lib.unique list);
        declared = sorted (
          lib.concatMap
            (
              protocol:
              map (port: "${protocol}:${toString port}") (
                spec.ns.publishToHost.${protocol} ++ spec.ns.ingress.fromTunnel.${protocol}
              )
            )
            [
              "tcp"
              "udp"
            ]
        );
      in
      lib.optional (
        spec.publish
        && (
          sorted (unit.SocketBindAllow or [ ]) != declared
          || !builtins.elem "any" (unit.SocketBindDeny or [ ])
        )
      ) "svc-${spec.name} restrictBind allows ${builtins.toJSON unit.SocketBindAllow or [ ]}"
    ) namespaces;
in
{
  batch = { inherit modules check; };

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
        publishToHost = { inherit (ns.publishToHost) tcp udp; };
        inherit (ns.ingress) fromTunnel;
        gateway = if ns.portForwarding.enable then ns.portForwarding.gateway else null;
        inherit (ns.derived.hostLink) nsInterface hostInterface;
        hostAddress = ns.derived.hostLink.hostAddressIPv4;
        # The script names the policy by its place under /etc.
        unitText =
          let
            etc = "vpn-confinement/${spec.name}/policy.nft";
          in
          map (builtins.replaceStrings [ "/etc/${etc}" ] [ "${config.environment.etc.${etc}.source}" ]) (
            textOf netns
          );
      }
    ) namespaces;
}
