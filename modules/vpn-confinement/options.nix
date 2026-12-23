{ lib, config, ... }:
let
  inherit (lib)
    literalExpression
    mkDefault
    mkIf
    mkMerge
    mkOption
    types
    ;
  addresses = import ./addresses.nix { inherit lib; };
  names = import ./names.nix { inherit lib; };
  vpnTypes = import ./types.nix { inherit lib; };
  cfg = config.services.vpnConfinement;
  enabledNames = lib.attrNames (lib.filterAttrs (_: ns: ns.enable) cfg.namespaces);

  option =
    type: default: description:
    mkOption { inherit type default description; };
  bool = option types.bool;
  ports = description: option (types.listOf types.port) [ ] description;
  readOnly =
    type: description:
    mkOption {
      type = types.nullOr type;
      readOnly = true;
      inherit description;
    };
  # Old option paths. assertions/namespace.nix reports their use.
  removed =
    type: description:
    mkOption {
      type = types.nullOr type;
      default = null;
      visible = false;
      inherit description;
    };

  # TCP ports that sockets on the host proxy into the namespace.
  proxiedPortsOption =
    extraOptions: description:
    mkOption {
      type = types.listOf (
        types.coercedTo types.port (port: { inherit port; }) (
          types.submodule (
            { config, ... }: {
              options = {
                port = mkOption {
                  type = types.port;
                  description = "Port that the service listens on.";
                };
                hostPort = mkOption {
                  type = types.port;
                  default = config.port;
                  defaultText = literalExpression "port";
                  description = "Port that clients connect to on the host.";
                };
              }
              // extraOptions;
            }
          )
        )
      );
      default = [ ];
      example = literalExpression "[ 8080 { port = 80; hostPort = 8081; } ]";
      inherit description;
    };

  mdnsOption = option (types.nullOr (
    types.submodule {
      options = {
        name = mkOption {
          type = types.strMatching "[^[:cntrl:]]{1,63}";
          example = "Transmission on %h";
          description = "Name that other machines show. %h stands for the host name.";
        };
        type = mkOption {
          type = types.strMatching "_[A-Za-z0-9-]{1,15}[.]_tcp";
          default = "_http._tcp";
          description = "Service type. The default is a web page.";
        };
      };
    }
  )) null "Announce this port on the local network over mDNS, with the host's Avahi.";

  peerOptions = {
    publicKey = mkOption {
      type = types.singleLineStr;
      description = "Base64 public key of the VPN server.";
    };
    endpoint = mkOption {
      type = vpnTypes.endpoint;
      example = "192.0.2.1:51820";
      description = ''
        VPN server endpoint. Use a literal IP. A host name needs
        wireguard.allowHostnameEndpoints; the shorthand then re-resolves it
        every 300 seconds.
      '';
    };
    presharedKeyFile =
      option (types.nullOr vpnTypes.secretFile) null
        "Optional preshared key file outside the Nix store.";
    persistentKeepalive = option (types.nullOr (
      types.ints.between 1 65535
    )) null "Optional keepalive interval in seconds.";
  };

  namespaceModule =
    { name, config, ... }:
    let
      hostLinkEnabled =
        config.hostLink.enable || config.publishToHost.tcp != [ ] || config.publishToHost.udp != [ ];
      subnet =
        if config.hostLink.subnetIPv4 != null then
          config.hostLink.subnetIPv4
        else
          names.hostLinkSubnet name;
      derivedFwMark = names.endpointPinningMark config.wireguard.interface;
    in
    {
      options = {
        enable = bool true "Whether to manage this namespace. Set false to keep a declared namespace inactive.";

        securityProfile =
          option
            (types.enum [
              "balanced"
              "highAssurance"
            ])
            "balanced"
            ''How strict the checks are. "balanced" warns about most risky settings. "highAssurance" rejects them, and requires strict DNS and egress.allowedCidrs.'';

        servicePolicy =
          option
            (types.enum [
              "profile"
              "enforced"
            ])
            "profile"
            ''
              Service privilege validation, independent of tunnel destination policy.
              "profile" applies the checks of securityProfile. "enforced" additionally
              requires NoNewPrivileges, empty capability sets, verified lifecycle
              command syntax and verified socket confinement, and rejects every
              per-service exception flag. Every profile requires non-root services.
            '';

        wireguard = {
          interface =
            option vpnTypes.interfaceName "wg0"
              "Name of the WireGuard interface in this namespace. Each namespace needs a different one.";

          configFile = option (types.nullOr vpnTypes.secretFile) null ''
            Path of the WireGuard file from the VPN provider, outside the Nix
            store. Do not set privateKeyFile, addresses, mtu or peer as well.
            The file also gives the DNS servers, unless you set dns.servers. It
            is read when the tunnel starts, so mistakes in it are reported then and not at
            build time. Commands in it (PostUp and similar) never run, and
            IPv6 entries are left out while ipv6.mode = "disable". Endpoints
            may be host names: the host resolves them, and endpointPinning
            follows. Rejected in highAssurance.
          '';

          privateKeyFile = option (types.nullOr vpnTypes.secretFile) null ''
            Private key file for the tunnel that wireguard.peer defines, outside
            the Nix store.
          '';
          addresses = option (types.listOf vpnTypes.cidr) [ ] ''
            Addresses of the tunnel that wireguard.peer defines, with prefix,
            such as 10.64.0.2/32.
          '';
          mtu =
            option (types.nullOr types.ints.positive) null
              "MTU of the tunnel that wireguard.peer defines. Null uses the default.";
          peer = option (types.nullOr (types.submodule { options = peerOptions; })) null ''
            The VPN server, for a tunnel with one peer. When set, the module defines
            networking.wireguard.interfaces.<interface> from privateKeyFile,
            addresses, mtu and this peer, routing 0.0.0.0/0 (and ::/0 when
            ipv6.mode = "tunnel") through it. Define networking.wireguard
            directly for several peers or other settings.
          '';

          allowInsecureKeyMaterial = bool false ''
            Compatibility exception for inline or Nix-store WireGuard keys.
            Rejected in highAssurance. Prefer root-owned key files.
          '';

          socketNamespace = option (types.nullOr vpnTypes.namespaceName) null ''
            Advanced: namespace in which the WireGuard UDP socket is created.
            Null or "init" keeps it in the host namespace.
          '';

          allowHostnameEndpoints = bool false ''
            Allow hostname:port peer endpoints in Nix settings; configFile does
            not need this. nixpkgs resolves them with
            `wg set` inside the confinement namespace, which normally succeeds
            only through the host's nscd, so the host resolver sees the
            provider's host name. Literal IP endpoints are the secure default.
          '';

          endpointPinning = {
            enable = mkOption {
              type = types.bool;
              default = !config.wireguard.allowHostnameEndpoints;
              defaultText = literalExpression "!wireguard.allowHostnameEndpoints";
              description = ''
                Allow this tunnel's encrypted UDP traffic only to its peers'
                endpoints, with an nftables table in the socket namespace.
                Peers in Nix options then need an IP address as endpoint. With
                configFile, an endpoint may be a host name: the table follows
                the addresses it resolves to.
              '';
            };
            fwMark = mkOption {
              type = types.nullOr vpnTypes.fwMark;
              default = derivedFwMark;
              defaultText = lib.literalMD "derived from `wireguard.interface`";
              apply = mark: if mark == null then derivedFwMark else mark;
              description = "Firewall mark that identifies this interface's encrypted UDP traffic.";
            };
          };
        };

        dns = {
          mode =
            option
              (types.enum [
                "strict"
                "compat"
              ])
              "strict"
              ''
                Tunnel-side DNS policy. "strict" allows port 53 only to dns.servers
                and drops other DNS ports (53, 853, 5353, 5355) on the tunnel.
                "compat" lets applications use any DNS server through the tunnel.
                Both modes give services the namespace resolv.conf and block host
                resolver IPC; see dns.allowHostResolverIPC.
              '';
          servers =
            option (types.listOf vpnTypes.ip) [ ]
              "Resolvers reachable through the tunnel, written to the namespace resolv.conf. Required, unless wireguard.configFile names some.";
          search =
            option (types.listOf vpnTypes.domain) [ ]
              "Search domains written to the namespace resolv.conf.";
          allowHostResolverIPC = bool false ''
            Let services reach host resolver IPC: nscd, systemd-resolved and
            the whole system bus, with every other service on it. Name lookups
            are then resolved by the host, outside the tunnel.
          '';
        };

        ipv6.mode = option (types.enum [
          "disable"
          "tunnel"
        ]) "disable" "IPv6 inside the namespace: disabled (fail closed), or routed through the tunnel.";

        ingress.fromHost.tcp = removed (types.listOf types.port) "Renamed to publishToHost.tcp.";
        ingress.fromTunnel = {
          tcp = ports "TCP ports accepted from the WireGuard interface.";
          udp = ports "UDP ports accepted from the WireGuard interface.";
        };

        publishToHost = {
          tcp = ports ''
            TCP ports that programs on the host reach at the namespace's own
            address, derived.hostLink.nsAddressIPv4, and not at localhost: for
            that, use publishToLocalhost. The service must listen there or on
            0.0.0.0. Enables the host link.
          '';
          udp = ports ''
            UDP ports that programs on the host reach at the namespace's own
            address, derived.hostLink.nsAddressIPv4. Enables the host link. DNS
            uses both protocols: list its port here and in publishToHost.tcp.
          '';
        };

        publishToLocalhost.tcp = proxiedPortsOption { } ''
          TCP ports that programs on the host reach at localhost, such as a web
          UI at http://localhost:8080. A proxy connects to the service at the
          namespace's 127.0.0.1, so the service must listen there or on 0.0.0.0,
          and sees every client as local.
        '';

        publishToLan = {
          tcp = proxiedPortsOption { mdns = mdnsOption; } ''
            TCP ports that the local network, and the host itself, reach at the
            host's address. Opens them in networking.firewall; only addresses in
            allowedCidrs can connect. A proxy connects to the service at the
            namespace's 127.0.0.1, so the service must listen there or on 0.0.0.0,
            and sees every client as local: turn off any option that skips its
            login for localhost.
          '';
          allowedCidrs = mkOption {
            type = types.listOf vpnTypes.cidr;
            default = [
              "10.0.0.0/8"
              "172.16.0.0/12"
              "192.168.0.0/16"
              "169.254.0.0/16"
              "fc00::/7"
              "fe80::/10"
            ];
            example = [ "192.168.1.0/24" ];
            description = ''
              Client addresses that may connect to publishToLan ports. The
              default is every private range, so a port stays closed to the
              Internet even on a host with a public address. systemd enforces
              this with a cgroup filter. Inside a container that lacks one, it
              only logs a warning: restrict the port in the firewall there.
            '';
          };
        };

        connectToHost.tcp = ports ''
          Host TCP ports that confined services reach at 127.0.0.1:<port> in
          the namespace. systemd-socket-proxyd forwards each connection to the
          same port on the host's 127.0.0.1, so the host service sees a local
          client: one that trusts localhost grants it full access.
        '';

        connectToLan.tcp = mkOption {
          type = types.listOf (
            types.submodule (
              { config, ... }: {
                options = {
                  address = mkOption {
                    type = vpnTypes.lanAddress;
                    description = "Address of the machine on the local network.";
                  };
                  port = mkOption {
                    type = types.port;
                    description = "TCP port on that machine.";
                  };
                  localPort = mkOption {
                    type = types.port;
                    default = config.port;
                    defaultText = literalExpression "port";
                    description = "Port at 127.0.0.1 in the namespace that leads there.";
                  };
                };
              }
            )
          );
          default = [ ];
          example = literalExpression ''[ { address = "192.168.1.20"; port = 5432; } ]'';
          description = ''
            Single TCP ports of other machines on the local network that
            confined services reach at 127.0.0.1:<localPort> in the namespace.
            systemd-socket-proxyd forwards each connection from the host, outside
            the tunnel. Only private addresses are possible.
          '';
        };

        portForwarding = {
          enable = bool false ''
            Ask the VPN provider for a port over NAT-PMP, as Proton VPN offers it,
            and keep it open on the tunnel side for TCP and UDP. The provider
            chooses the port: give it to the service with
            vpn.forwardedPortVariable. It closes within two minutes when
            the provider stops renewing it. For a fixed port, use ingress.fromTunnel.
          '';
          gateway =
            option vpnTypes.ipv4 "10.2.0.1"
              "Address inside the tunnel that answers NAT-PMP. The default is that of Proton VPN.";
        };

        egress = {
          mode =
            option
              (types.enum [
                "allowAllTunnel"
                "allowList"
              ])
              "allowAllTunnel"
              ''
                Where services may connect through the tunnel. "allowAllTunnel"
                allows every destination. "allowList" allows only what allowedCidrs,
                allowedTcpPorts and allowedUdpPorts permit; the DNS servers stay
                reachable. highAssurance uses "allowList" by default.
              '';
          allowedTcpPorts = ports "Destination TCP ports allowed in allowList mode: at the addresses in allowedCidrs, or at every address if that is empty.";
          allowedUdpPorts = ports "Destination UDP ports allowed in allowList mode: at the addresses in allowedCidrs, or at every address if that is empty.";
          allowedCidrs =
            option (types.listOf vpnTypes.cidr) [ ]
              "Destination addresses or CIDRs allowed in allowList mode: only on the allowed ports, or on every port if both port lists are empty. Required in highAssurance.";
          allowEssentialIcmp = removed types.bool "Removed: related ICMP errors are always accepted.";
        };

        hostLink = {
          enable = bool false "Create a veth link between the host and this namespace, even when publishToHost is empty.";
          hostIf = removed types.str "Removed: see derived.hostLink.hostInterface.";
          nsIf = removed types.str "Removed: see derived.hostLink.nsInterface.";
          subnetIPv4 = option (types.nullOr vpnTypes.ipv4Slash30) null ''
            Host link /30. Null derives a stable subnet from the namespace name
            in 169.254.0.0/16, outside its reserved first and last /24.
          '';
        };

        derived.hostLink = {
          enable = mkOption {
            type = types.bool;
            readOnly = true;
            description = "Whether the host link is active.";
          };
          hostInterface = readOnly types.str "Host-side veth name, derived from the namespace name.";
          nsInterface = readOnly types.str "Namespace-side veth name, derived from the namespace name.";
          subnetIPv4 = readOnly types.str "Effective host link /30.";
          hostAddressIPv4 = readOnly types.str "Host-side address of the host link.";
          nsAddressIPv4 = readOnly types.str "Namespace-side address of the host link. Services in publishToHost must listen here or on 0.0.0.0.";
        };
      };

      config = mkMerge [
        (mkIf (config.securityProfile == "highAssurance") { egress.mode = mkDefault "allowList"; })
        { publishToHost.tcp = mkIf (config.ingress.fromHost.tcp != null) config.ingress.fromHost.tcp; }
        {
          derived.hostLink =
            let
              when = value: if hostLinkEnabled then value else null;
              inherit (addresses.hostLinkAddresses subnet) hostAddressIPv4 nsAddressIPv4;
            in
            {
              enable = hostLinkEnabled;
              hostInterface = when (names.hostLinkInterface "host" name);
              nsInterface = when (names.hostLinkInterface "ns" name);
              subnetIPv4 = when subnet;
              hostAddressIPv4 = when hostAddressIPv4;
              nsAddressIPv4 = when nsAddressIPv4;
            };
        }
      ];
    };
in
{
  options.services.vpnConfinement = {
    enable = mkOption {
      type = types.bool;
      default = cfg.namespaces != { };
      defaultText = literalExpression "services.vpnConfinement.namespaces != { }";
      description = "Whether to confine selected systemd services to per-namespace WireGuard tunnels.";
    };

    defaultNamespace = mkOption {
      type = types.nullOr vpnTypes.namespaceName;
      default = if lib.length enabledNames == 1 then lib.head enabledNames else null;
      defaultText = lib.literalMD "the only enabled namespace, if exactly one is enabled";
      description = "Namespace for vpn-enabled services and sockets that do not set vpn.namespace.";
    };

    namespaces = mkOption {
      type = types.attrsOf (types.submodule namespaceModule);
      default = { };
      description = ''
        Confinement namespaces keyed by name. Each gets a network namespace
        (unit vpn-confinement-netns@<name>), a default-drop nftables policy and
        a WireGuard interface. A new firewall policy is loaded in place.
        Changing the interface, ipv6.mode or whether there is a host link
        rebuilds the namespace and restarts its tunnel and services.
      '';
    };
  };
}
