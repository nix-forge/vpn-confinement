# Rejection and acceptance table. Each attribute is one NixOS evaluation
# (a batch); see default.nix for the matching rules.
#
# A case is { anchor, module, expect ? [ ], warn ? [ ], noWarn ? [ ],
# option ? path }. expect lists one key phrase per failed
# assertion the case must cause; an empty list means the case is accepted.
# option names the definition that may instead fail at its type.
{
  pkgs,
  lib,
  mkNamespace,
  mkService,
}:
let
  inherit (lib) imap0 listToAttrs nameValuePair;
  bin = name: "${pkgs.coreutils}/bin/${name}";

  # Cases about services: each service is named after its case.
  services = lib.mapAttrs (
    name: case:
    {
      anchor = "systemd.services.${name}";
      module = lib.recursiveUpdate (mkService name (case.service or { })) (case.extra or { });
    }
    // removeAttrs case [
      "service"
      "extra"
    ]
  );

  # Cases about namespaces: each has its own namespace and interface.
  namespaces = lib.mapAttrs (
    name: case:
    {
      anchor = "services.vpnConfinement.namespaces.${name}";
      module = mkNamespace {
        inherit name;
        # Interface names are limited to 15 characters.
        interface = case.interface or "wg-${builtins.substring 0 8 (builtins.hashString "sha256" name)}";
        ns = case.ns or { };
        wg = case.wg or { };
      };
    }
    // lib.optionalAttrs (case ? option) {
      option = [
        "services"
        "vpnConfinement"
        "namespaces"
        name
      ]
      ++ case.option;
    }
    // removeAttrs case [
      "ns"
      "wg"
      "interface"
      "option"
    ]
  );

  # One case per value: prefix0, prefix1, ...
  family =
    prefix: values: f:
    listToAttrs (imap0 (i: value: nameValuePair "${prefix}${toString i}" (f value)) values);

  execFields = [
    "ExecStart"
    "ExecStartPre"
    "ExecStartPost"
    "ExecCondition"
    "ExecStop"
    "ExecStopPost"
    "ExecReload"
  ];
  privilegedPrefixes = [
    "+"
    "!"
    "!!"
    "-+"
    "@:+"
    "\t+"
  ];
  # Every privileged prefix on every lifecycle command field.
  privilegedCommands =
    expect:
    listToAttrs (
      lib.concatLists (
        imap0 (
          fi: field:
          imap0 (
            pi: prefix:
            nameValuePair "px-${toString fi}${toString pi}" {
              service.serviceConfig.${field} = "${prefix}${bin "true"}";
              inherit expect;
            }
          ) privilegedPrefixes
        ) execFields
      )
    );

  # Syntax the module cannot prove free of privileged prefixes.
  unverifiedCommands = [
    "\"+/bin/true\""
    "\\x2b/bin/true"
    "/bin/true ; +/bin/true"
    "'!/bin/true'"
    "\"relative-executable\""
    "\"/bin/tr\\ue\""
    "/bin/true\n/bin/false"
    "/bin/true\r/bin/false"
    "\"/bin/true\" ; /bin/false"
  ];
  capabilityEncodings = [
    "13"
    "0xd"
    "0b1101"
    "0o15"
    "'CAP_NET_RAW'"
    "\"CAP_NET_ADMIN\""
    "~CAP_CHOWN"
  ];
  hostSocket.listenStreams = [ "127.0.0.1:18080" ];

  # A uid-0 account under another name, for root detection by uid.
  rootAliases = {
    users.enforceIdUniqueness = false;
    users.users = {
      root-alias = {
        uid = 0;
        group = "root";
        isSystemUser = true;
      };
      renamed-root = {
        name = "effective-root";
        uid = 0;
        group = "root";
        isSystemUser = true;
      };
    };
  };

  # Cases shared by every profile that validates services.
  serviceValidation =
    services {
      root-user = {
        service.serviceConfig.User = "root";
        expect = [ "non-root" ];
      };
      root-alias-user = {
        service.serviceConfig.User = "root-alias";
        expect = [ "non-root" ];
      };
      renamed-root-user = {
        service.serviceConfig.User = "effective-root";
        expect = [ "non-root" ];
      };
      # DynamicUser reuses an existing account named after the unit.
      root = {
        expect = [ "non-root" ];
      };
      "root@instance" = {
        expect = [ "non-root" ];
      };
      "root-alias@instance" = {
        expect = [ "non-root" ];
      };
      "safe@instance" = {
        service.serviceConfig = {
          ExecReloadPost = bin "true";
          PermissionsStartOnly = false;
        };
      };
      "spec-i@root" = {
        service.serviceConfig.User = "%i";
        expect = [ "literal User" ];
      };
      "spec-u@root" = {
        service.serviceConfig.User = "%U";
        expect = [ "literal User" ];
      };
      permissions-start-only = {
        service.serviceConfig.PermissionsStartOnly = true;
        expect = [ "PermissionsStartOnly" ];
      };
      reload-post = {
        service.serviceConfig.ExecReloadPost = "+${bin "true"}";
        expect = [ "ExecReloadPost" ];
      };
      host-activation = {
        extra.systemd.sockets.host-activation = hostSocket;
        expect = [ "host activation" ];
      };
      inherited-socket = {
        service.serviceConfig.Sockets = [ "other-host.socket" ];
        extra.systemd.sockets.other-host = hostSocket;
        expect = [ "host activation" ];
      };
      unresolved-socket = {
        service.serviceConfig.Sockets = "unresolved.socket";
        expect = [ "host activation" ];
      };
      targeted-socket = {
        extra.systemd.sockets.targets-other = hostSocket // {
          socketConfig.Service = "targeted-socket.service";
        };
        expect = [ "host activation" ];
      };
      string-accept-socket = {
        extra.systemd.sockets.string-accept-socket = hostSocket // {
          socketConfig.Accept = "no";
        };
        expect = [ "host activation" ];
      };
      "template@" = {
        extra.systemd.sockets.template = hostSocket // {
          socketConfig.Accept = true;
        };
        expect = [ "host activation" ];
      };
      confined-activation = {
        extra.systemd.sockets.confined-activation = hostSocket // {
          vpn = {
            enable = true;
            namespace = "vpnapps";
          };
        };
      };
      unrelated-sockets = {
        extra.systemd.sockets = {
          disabled-unrelated = hostSocket // {
            enable = false;
          };
          unrelated-accept = hostSocket // {
            socketConfig.Accept = "yes";
          };
        };
      };
      ordinary-arguments = {
        service.serviceConfig.ExecStart = "-/bin/echo '+hello' '!hello'";
      };
    }
    // services (
      family "zero-user-" [ "0" "00" "000" 0 ] (user: {
        service.serviceConfig.User = user;
        expect = [ "non-root" ];
      })
      // family "space-user-" [ " " "\t" " root" "root " " root " "0\n" ] (user: {
        service.serviceConfig.User = user;
        expect = [ "literal User" ];
      })
      // family "unverified-" unverifiedCommands (command: {
        service.serviceConfig.ExecStart = command;
        expect = [ "unverified executable syntax" ];
      })
      //
        family "quoted-"
          [ "\"${bin "sleep"}\" infinity" "'${bin "sleep"}' infinity\n" "${bin "sleep"} infinity\r\n\t " ]
          (command: {
            service.serviceConfig.ExecStart = command;
          })
      // privilegedCommands [ "privileged command" ]
    );

  highAssurance = {
    securityProfile = "highAssurance";
    egress.allowedCidrs = [ "192.0.2.0/24" ];
  };
  hostnamePeer = {
    dynamicEndpointRefreshSeconds = 300;
    peers = [
      {
        publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
        endpoint = "vpn.example.test:51820";
        allowedIPs = [ "0.0.0.0/0" ];
      }
    ];
  };
  tunnel6 = {
    ns.ipv6.mode = "tunnel";
    wg.peers = [
      {
        publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
        endpoint = "192.0.2.1:51820";
        allowedIPs = [
          "0.0.0.0/0"
          "::/0"
        ];
      }
    ];
  };
in
{
  high-assurance = {
    modules = [
      rootAliases
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
        ns = highAssurance;
      })
    ];
    cases =
      serviceValidation
      // services (
        family "cap-bounding-" capabilityEncodings (value: {
          service.serviceConfig.CapabilityBoundingSet = value;
          expect = [ "grants capabilities" ];
        })
        // family "cap-ambient-" capabilityEncodings (value: {
          service.serviceConfig.AmbientCapabilities = value;
          expect = [ "grants capabilities" ];
        })
        // {
          cap-raw = {
            service.serviceConfig = {
              CapabilityBoundingSet = [ "CAP_NET_RAW" ];
              AmbientCapabilities = [ "CAP_NET_RAW" ];
            };
            expect = [ "grants capabilities" ];
          };
          cap-tab = {
            service.serviceConfig.CapabilityBoundingSet = "CAP_NET_BIND_SERVICE\tCAP_NET_ADMIN";
            expect = [ "grants capabilities" ];
          };
          cap-hidden = {
            service.serviceConfig.CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE CAP_NET_ADMIN" ];
            expect = [ "grants capabilities" ];
          };
          cap-hidden-exception = {
            service = {
              serviceConfig.CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE CAP_NET_ADMIN" ];
              vpn.allowUnsafeCapabilities = true;
            };
          };
          cap-known = {
            service.serviceConfig.CapabilityBoundingSet = [ "CAP_NET_BIND_SERVICE" ];
          };
          bounding-omitted = {
            service.serviceConfig.CapabilityBoundingSet = [ ];
            expect = [ "explicit CapabilityBoundingSet" ];
          };
          bounding-omitted-exception = {
            service = {
              serviceConfig.CapabilityBoundingSet = [ ];
              vpn.allowUnsafeCapabilities = true;
            };
          };
          af-packet = {
            service.vpn.extraAddressFamilies = [ "AF_PACKET" ];
            expect = [ "AF_PACKET" ];
          };
          command-exception = {
            service = {
              serviceConfig.ExecStart = "+${bin "true"}";
              vpn.allowPrivilegedCommands = true;
            };
          };
          legacy-command-exception = {
            service = {
              serviceConfig = {
                PermissionsStartOnly = true;
                ExecReloadPost = "+${bin "true"}";
              };
              vpn.allowPrivilegedCommands = true;
            };
          };
          host-socket-exception = {
            service.vpn.allowHostSockets = true;
            extra.systemd.sockets.host-socket-exception = hostSocket;
          };
          root-exception = {
            service = {
              serviceConfig.User = "%U";
              vpn.allowRoot = true;
            };
          };
        }
      )
      // namespaces {
        ha-no-cidrs = {
          ns = lib.recursiveUpdate highAssurance { egress.allowedCidrs = [ ]; };
          expect = [ "allowedCidrs" ];
        };
        ha-inline-key = {
          ns = highAssurance;
          wg = {
            privateKeyFile = null;
            privateKey = "test-only-not-a-secret";
          };
          expect = [ "privateKey" ];
        };
        ha-inline-psk = {
          ns = highAssurance;
          wg.peers = [
            {
              publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
              presharedKey = "test-only-not-a-secret";
              endpoint = "192.0.2.1:51820";
              allowedIPs = [ "0.0.0.0/0" ];
            }
          ];
          expect = [ "presharedKey" ];
        };
        ha-insecure-keys = {
          ns = lib.recursiveUpdate highAssurance { wireguard.allowInsecureKeyMaterial = true; };
          expect = [ "allowInsecureKeyMaterial" ];
        };
        ha-weakeners = {
          ns = lib.recursiveUpdate highAssurance {
            dns.allowHostResolverIPC = true;
            wireguard = {
              allowHostnameEndpoints = true;
              endpointPinning.enable = false;
            };
          };
          wg = hostnamePeer // {
            allowedIPsAsRoutes = false;
          };
          expect = [
            "allowHostResolverIPC"
            "allowHostnameEndpoints"
            "allowedIPsAsRoutes"
          ];
        };
        ha-compat-dns = {
          ns = lib.recursiveUpdate highAssurance { dns.mode = "compat"; };
          expect = [ "dns.mode" ];
        };
        ha-all-tunnel = {
          ns = lib.recursiveUpdate highAssurance { egress.mode = "allowAllTunnel"; };
          expect = [ "egress.mode" ];
        };
      };
  };

  enforced = {
    modules = [
      rootAliases
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
        ns = {
          servicePolicy = "enforced";
          egress.mode = "allowAllTunnel";
        };
      })
      (mkNamespace {
        name = "ha";
        interface = "wg-ha";
        ns = highAssurance // {
          servicePolicy = "enforced";
        };
      })
    ];
    check =
      config:
      lib.optional (
        !lib.hasInfix "CapabilityBoundingSet=\n" config.systemd.units."bounding-reset.service".text
      ) "an explicit empty CapabilityBoundingSet does not render a clearing directive";
    cases =
      serviceValidation
      // services (
        lib.foldl'
          (
            acc: field:
            acc
            //
              family "${field}-"
                [
                  "CAP_NET_ADMIN"
                  "CAP_SYS_ADMIN"
                  "CAP_NET_RAW"
                  "CAP_SYS_PTRACE"
                  "CAP_DAC_OVERRIDE"
                  "CAP_SETUID"
                  "CAP_NET_BIND_SERVICE"
                  "13"
                ]
                (cap: {
                  service.serviceConfig.${field} = [ cap ];
                  expect = [
                    "empty CapabilityBoundingSet"
                  ]
                  # These also undermine confinement, so they get the capability message.
                  ++ lib.optional (builtins.elem cap [
                    "CAP_NET_ADMIN"
                    "CAP_SYS_ADMIN"
                    "CAP_NET_RAW"
                    "13"
                  ]) "grants capabilities";
                })
          )
          { }
          [
            "CapabilityBoundingSet"
            "AmbientCapabilities"
          ]
        //
          family "exception-"
            [ "allowRoot" "allowUnsafeCapabilities" "allowPrivilegedCommands" "allowHostSockets" ]
            (flag: {
              service.vpn.${flag} = true;
              expect = [ "exception flags" ];
            })
        // {
          bounding-omitted = {
            service.serviceConfig.CapabilityBoundingSet = [ ];
            expect = [ "empty CapabilityBoundingSet" ];
          };
          bounding-reset = {
            service.serviceConfig.CapabilityBoundingSet = [ "" ];
          };
          new-privileges = {
            service.serviceConfig.NoNewPrivileges = false;
            expect = [ "NoNewPrivileges" ];
          };
          high-assurance-exception = {
            service.vpn = {
              namespace = "ha";
              allowPrivilegedCommands = true;
            };
            expect = [ "exception flags" ];
          };
        }
      );
  };

  balanced = {
    modules = [
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
      })
      (mkNamespace {
        name = "off";
        interface = "wg-off";
        ns.enable = false;
      })
    ];
    check =
      config:
      let
        legacy = config.services.vpnConfinement.namespaces.legacy-ingress;
      in
      lib.optional (
        legacy.publishToHost.tcp != [ 8080 ] || legacy.derived.hostLink.nsAddressIPv4 == null
      ) "the ingress.fromHost.tcp alias does not publish through the host link";
    cases =
      services (
        family "unverified-" (unverifiedCommands ++ [ "\"+/bin/true\"\n" ]) (command: {
          service.serviceConfig.ExecStart = command;
          warn = [
            "unverified executable syntax in ExecStart"
            "does not confirm"
          ];
          noWarn = [ "privileged command prefixes" ];
        })
        //
          family "privileged-"
            (
              map (prefix: "${prefix}/bin/true") privilegedPrefixes
              ++ [
                "+/bin/true\n"
                "!/bin/true\n"
              ]
            )
            (command: {
              service.serviceConfig.ExecStart = command;
              warn = [ "privileged command prefixes" ];
              noWarn = [ "unverified executable syntax" ];
            })
        //
          family "plain-"
            [
              ""
              " \t"
              "/bin/true"
              "-/bin/echo '+hello' '!hello'"
              "@:/bin/echo name"
              "\"/bin/true\""
              "'/bin/true'"
              "\"/bin/echo\" '+arg'"
              "/bin/true\n"
              "/bin/true\r\n\t "
            ]
            (command: {
              service.serviceConfig.ExecStart = command;
              noWarn = [
                "unverified executable syntax"
                "privileged command prefixes"
              ];
            })
        // {
          two-commands = {
            service.serviceConfig.ExecStart = [
              "+/bin/true"
              "\"relative-executable\""
            ];
            warn = [
              "privileged command prefixes"
              "unverified executable syntax"
            ];
          };
          root-balanced = {
            service.serviceConfig.User = "root";
            expect = [ "non-root" ];
          };
          # The pre-rename option name still works.
          root-opt-out = {
            service = {
              serviceConfig.User = "root";
              vpn.allowRootInHighAssurance = true;
            };
          };
          # A store path is a valid ExecStart, not only a string.
          derivation-command = {
            service.serviceConfig.ExecStart = pkgs.writeShellScript "derivation-command" "exec sleep infinity";
          };
          no-namespace = {
            service.vpn.namespace = null;
            expect = [ "vpn.namespace" ];
          };
          unknown-namespace = {
            service.vpn.namespace = "missing";
            expect = [ "unknown namespace" ];
          };
          disabled-namespace = {
            service.vpn.namespace = "off";
            expect = [ "disabled namespace" ];
          };
          manual-netns = {
            service.serviceConfig.NetworkNamespacePath = "/run/netns/elsewhere";
            expect = [ "NetworkNamespacePath" ];
          };
          joins-namespace = {
            service.unitConfig.JoinsNamespaceOf = "other.service";
            expect = [ "JoinsNamespaceOf" ];
          };
          private-network = {
            service.serviceConfig.PrivateNetwork = true;
            expect = [ "PrivateNetwork" ];
          };
          interface-restriction = {
            service.serviceConfig.RestrictNetworkInterfaces = "wg0";
            warn = [ "RestrictNetworkInterfaces" ];
          };
          af-packet-balanced = {
            service.vpn.extraAddressFamilies = [ "AF_PACKET" ];
            warn = [ "AF_PACKET" ];
          };
          raw-join = {
            service = {
              vpn.enable = false;
              serviceConfig.NetworkNamespacePath = "/run/netns/vpnapps";
            };
            warn = [ "vpn.enable" ];
          };
        }
      )
      // {
        socket-mismatch = {
          anchor = "systemd.sockets.socket-mismatch";
          module = lib.recursiveUpdate (mkService "socket-mismatch" { vpn.enable = false; }) {
            systemd.sockets.socket-mismatch = hostSocket // {
              vpn = {
                enable = true;
                namespace = "vpnapps";
              };
            };
          };
          expect = [ "vpn.enable" ];
        };
        socket-manual-netns = {
          anchor = "systemd.sockets.socket-manual-netns";
          module = lib.recursiveUpdate (mkService "socket-manual-netns" { }) {
            systemd.sockets.socket-manual-netns = hostSocket // {
              vpn = {
                enable = true;
                namespace = "vpnapps";
              };
              socketConfig.NetworkNamespacePath = "/run/netns/elsewhere";
              unitConfig.JoinsNamespaceOf = "other.service";
            };
          };
          expect = [
            "NetworkNamespacePath"
            "JoinsNamespaceOf"
          ];
        };
      }
      // namespaces {
        inline-key = {
          wg = {
            privateKeyFile = null;
            privateKey = "test-only-not-a-secret";
          };
          expect = [ "inline" ];
        };
        inline-key-exception = {
          ns.wireguard.allowInsecureKeyMaterial = true;
          wg = {
            privateKeyFile = null;
            privateKey = "test-only-not-a-secret";
          };
        };
        store-key = {
          wg.privateKeyFile = "/nix/store/example-private-key";
          expect = [ "Nix-store" ];
        };
        legacy-ingress = {
          ns.ingress.fromHost.tcp = [ 8080 ];
        };
        ipv6-server-disabled = {
          ns.dns.servers = [ "2001:db8::53" ];
          expect = [ "IPv6" ];
        };
        ipv6-cidr-disabled = {
          ns.egress.allowedCidrs = [ "2001:db8::/64" ];
          expect = [ "allowedCidrs" ];
        };
        ipv6-without-routes = {
          ns.ipv6.mode = "tunnel";
          expect = [ "IPv6 routes" ];
        };
        own-socket-namespace = {
          ns.wireguard.socketNamespace = "own-socket-namespace";
          expect = [ "socketNamespace" ];
        };
        hostname-endpoint = {
          ns.wireguard.endpointPinning.enable = false;
          wg = hostnamePeer;
          expect = [ "allowHostnameEndpoints" ];
        };
        hostname-allowed = {
          ns.wireguard = {
            allowHostnameEndpoints = true;
            endpointPinning.enable = false;
          };
          wg = hostnamePeer;
          warn = [ "hostname" ];
        };
        hostname-no-refresh = {
          ns.wireguard = {
            allowHostnameEndpoints = true;
            endpointPinning.enable = false;
          };
          wg = hostnamePeer // {
            dynamicEndpointRefreshSeconds = 0;
          };
          expect = [ "refresh" ];
        };
        pin-hostname = {
          ns.wireguard = {
            allowHostnameEndpoints = true;
            endpointPinning.enable = true;
          };
          wg = hostnamePeer;
          expect = [ "literal IP" ];
        };
        pin-fwmark = {
          ns.wireguard.endpointPinning.enable = true;
          wg.fwMark = "999";
          expect = [ "fwMark" ];
        };
        pin-unmanaged-birthplace = {
          ns.wireguard = {
            endpointPinning.enable = true;
            socketNamespace = "uplink";
          };
          warn = [ "uplink" ];
        };
        endpoint-no-port = {
          wg.peers = [
            {
              publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
              endpoint = "192.0.2.1";
              allowedIPs = [ "0.0.0.0/0" ];
            }
          ];
          expect = [ "endpoint" ];
        };
        endpoint-ipv6 = {
          ns.wireguard.endpointPinning.enable = true;
          wg.peers = [
            {
              publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
              endpoint = "[2001:db8::1]:51820";
              allowedIPs = [ "0.0.0.0/0" ];
            }
          ];
        };
        endpoint-ipv6-unbracketed = {
          wg.peers = [
            {
              publicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";
              endpoint = "2001:db8::1:51820";
              allowedIPs = [ "0.0.0.0/0" ];
            }
          ];
          expect = [ "endpoint" ];
        };
        resolver-ipc = {
          ns.dns.allowHostResolverIPC = true;
          warn = [ "allowHostResolverIPC" ];
        };
      };
  };

  # Address and name syntax that reaches firewall rules and resolver files.
  # Each value gets its own namespace, in IPv6 tunnel mode so IPv6 is allowed.
  # Invalid values may fail at their option type, which can stop the whole
  # assertion list from evaluating, so valid values get their own batch.
  syntax-accepted.cases = namespaces (
    family "good-server-" [ "::" "2001:db8::1" "::ffff:192.0.2.1" "192.0.2.1" ] (server: {
      ns = lib.recursiveUpdate tunnel6.ns { dns.servers = [ server ]; };
      inherit (tunnel6) wg;
    })
    // family "good-cidr-" [ "192.0.2.1/32" "2001:db8::/32" "192.0.2.1" "::/0" ] (cidr: {
      ns = lib.recursiveUpdate tunnel6.ns { egress.allowedCidrs = [ cidr ]; };
      inherit (tunnel6) wg;
    })
    // {
      "vpn.apps-1" = { };
      search-domains.ns.dns.search = [
        "example.test"
        "corp"
      ];
    }
  );

  syntax-rejected = {
    cases =
      services {
        family-name = {
          service.vpn.extraAddressFamilies = [ "packet" ];
          option = [
            "systemd"
            "services"
            "family-name"
            "vpn"
            "extraAddressFamilies"
          ];
          expect = [ "extraAddressFamilies" ];
        };
      }
      // namespaces (
        {
          search-domain = {
            ns.dns.search = [ "bad search" ];
            option = [
              "dns"
              "search"
            ];
            expect = [ "dns.search" ];
          };
        }
        //
          family "bad-server-"
            [
              "192.0.02.1"
              "192.0.2.256"
              "192.0.2.1::"
              "2001:192.0.2.1::1"
              "00001::1"
              "::ffff:192.0.2.256"
              "2001:db8::1/64"
              "dns.example.test"
            ]
            (server: {
              ns = lib.recursiveUpdate tunnel6.ns { dns.servers = [ server ]; };
              inherit (tunnel6) wg;
              option = [
                "dns"
                "servers"
              ];
              expect = [ "dns.servers" ];
            })
        //
          family "bad-cidr-" [ "192.0.2.1/033" "192.0.2.0/33" "2001:db8::/129" "10.0.0.0/8/8" "192.0.2.0/" ]
            (cidr: {
              ns = lib.recursiveUpdate tunnel6.ns { egress.allowedCidrs = [ cidr ]; };
              inherit (tunnel6) wg;
              option = [
                "egress"
                "allowedCidrs"
              ];
              expect = [ "allowedCidrs" ];
            })
        // family "bad-interface-" [ "-wg0" "wg0-" "wg-abcdefghijklm" "wg 0" ] (interface: {
          inherit interface;
          option = [
            "wireguard"
            "interface"
          ];
          expect = [ "wireguard.interface" ];
        })
      );
    # syntax-rejected needs the vpnapps namespace for its service case.
    modules = [
      (mkNamespace {
        name = "vpnapps";
        interface = "wg0";
      })
    ];
  };

  # Global checks need one evaluation each: their messages name no unit.
  disabled-service = {
    modules = [
      { services.vpnConfinement.enable = lib.mkForce false; }
      (mkService "probe" { })
    ];
    cases.refused = {
      anchor = "";
      expect = [ "refusing to run without confinement" ];
    };
  };

  disabled-socket = {
    modules = [
      { services.vpnConfinement.enable = lib.mkForce false; }
      {
        systemd.sockets.probe = hostSocket // {
          vpn.enable = true;
        };
      }
    ];
    cases.refused = {
      anchor = "";
      expect = [ "refusing to run without confinement" ];
    };
  };

  interface-collision = {
    modules = [
      (mkNamespace {
        name = "first";
        interface = "wg-first";
        ns.hostLink = {
          enable = true;
          hostIf = "shared-if";
          nsIf = "first-ns";
        };
      })
      (mkNamespace {
        name = "second";
        interface = "wg-second";
        ns.hostLink = {
          enable = true;
          hostIf = "second-host";
          nsIf = "shared-if";
        };
      })
    ];
    cases.collision = {
      anchor = "";
      expect = [ "unique" ];
    };
  };

  missing-interface = {
    modules = [
      {
        services.vpnConfinement.namespaces.vpnapps = {
          enable = true;
          wireguard.interface = "wg-missing";
          dns.servers = [ "10.64.0.1" ];
        };
      }
    ];
    cases.missing = {
      anchor = "";
      expect = [ "wg-missing" ];
    };
  };
}
//
  lib.mapAttrs
    (name: _value: {
      modules = [
        (mkNamespace {
          inherit name;
          interface = "wg0";
        })
      ];
      cases.name = {
        anchor = "";
        # The only namespace is also the default, whose type may reject it.
        option = [
          "services"
          "vpnConfinement"
          "defaultNamespace"
        ];
        expect = [ "services.vpnConfinement.namespaces" ];
      };
    })
    {
      "-vpnapps" = null;
      "." = null;
      ".." = null;
    }
