# Option types and the service audit's syntax classification, tested at
# their functions: one line per input, no NixOS evaluation. cases.nix keeps
# one case per rule to prove each result reaches its assertion or warning.
{
  lib,
  audit,
  types,
}:
let
  # Failures of f over values, each compared with the expected result.
  expect =
    what: f: expected: values:
    map (value: "pure: ${what} ${builtins.toJSON value} gave ${builtins.toJSON (f value)}") (
      builtins.filter (value: f value != expected) values
    );

  # Whether an ExecStart value gets the command warning: a privileged
  # prefix or syntax the check cannot read.
  risk = command: audit.commandWarnings { ExecStart = command; } != [ ];
  prefixes = [
    "+"
    "!"
    "!!"
    "-+"
    "@:+"
    "\t+"
  ];

  # Accounts by name and uid, and a DynamicUser service named after a unit.
  users = lib.mapAttrs (name: uid: { inherit name uid; }) {
    root-alias = 0;
    effective-root = 0;
    app = 1000;
  };
  root =
    service:
    audit.runsAsRoot users {
      name = service.name or "app";
      serviceConfig = removeAttrs service [ "name" ];
    };
  dynamic = name: {
    inherit name;
    DynamicUser = true;
  };
  unsafe = field: value: audit.unsafeCapabilities { ${field} = value; };

  # Accounts with a user manager (login users) or privileged groups.
  accounts =
    lib.mapAttrs
      (
        name: account:
        {
          inherit name;
          uid = 900;
          isNormalUser = false;
          group = name;
          extraGroups = [ ];
          shell = "/run/current-system/sw/bin/nologin";
        }
        // account
      )
      {
        system = { };
        normal.isNormalUser = true;
        lingering.linger = true;
        shell = {
          uid = 1500;
          shell = "/run/current-system/sw/bin/bash";
        };
        high-nologin.uid = 1500;
        wheel-member.extraGroups = [ "wheel" ];
      };
  as = User: serviceConfig: {
    serviceConfig = {
      inherit User;
    }
    // serviceConfig;
  };
  # A sandbox with a private /run that binds two paths back itself.
  sandbox = {
    TemporaryFileSystem = [ "/run:ro" ];
    InaccessiblePaths = [ "-/nix/var/nix/daemon-socket" ];
    BindReadOnlyPaths = [
      "/nix/store/x-resolv:/run/systemd/resolve/stub-resolv.conf"
      "/run/postgresql"
    ];
  };
  hostPaths = key: value: audit.hostPathAccess sandbox { ${key} = value; } != [ ];
  families = value: audit.addressFamilies { RestrictAddressFamilies = value; };
  # Values each option type must accept and reject.
  typeCases = {
    ip = {
      good = [
        "::"
        "2001:db8::1"
        "::ffff:192.0.2.1"
        "192.0.2.1"
      ];
      bad = [
        "192.0.02.1"
        "192.0.2.256"
        "192.0.2.1::"
        "2001:192.0.2.1::1"
        "00001::1"
        "::ffff:192.0.2.256"
        "2001:db8::1/64"
        "dns.example.test"
      ];
    };
    cidr = {
      good = [
        "192.0.2.1/32"
        "2001:db8::/32"
        "192.0.2.1"
        "::/0"
      ];
      bad = [
        "192.0.2.1/033"
        "192.0.2.0/33"
        "2001:db8::/129"
        "10.0.0.0/8/8"
        "192.0.2.0/"
      ];
    };
    lanAddress = {
      good = [
        "10.0.0.1"
        "172.16.0.1"
        "172.31.255.254"
        "192.168.1.20"
        "fd00::20"
      ];
      bad = [
        "172.15.0.1"
        "172.32.0.1"
        "192.169.0.1"
        "100.0.0.1"
        "192.0.2.1"
        "127.0.0.1"
        "2001:db8::1"
        "fe80::1"
        "fc::1"
        "192.168.1.0/24"
        "nas.lan"
      ];
    };
    environmentVariable = {
      good = [
        "PORT"
        "_port1"
      ];
      bad = [
        "1PORT"
        "A=B"
        "A B"
        ""
      ];
    };
    domain = {
      good = [
        "example.test"
        "corp"
      ];
      bad = [ "bad search" ];
    };
    endpoint = {
      good = [
        "192.0.2.1:51820"
        "[2001:db8::1]:51820"
        "vpn.example.test:51820"
      ];
      bad = [
        "192.0.2.1"
        "2001:db8::1:51820"
      ];
    };
    namespaceName = {
      good = [
        "vpnapps"
        "vpn.apps-1"
      ];
      bad = [
        "-vpnapps"
        "."
        ".."
      ];
    };
    interfaceName = {
      good = [
        "wg0"
        "wg-abcdefghijkl"
      ];
      bad = [
        "-wg0"
        "wg0-"
        "wg-abcdefghijklm"
        "wg 0"
      ];
    };
    runtimePath = {
      good = [
        "/run/postgresql"
        "/run/secrets/db.key"
        "/run/postgresql/.s.PGSQL.5432"
      ];
      bad = [
        "/run"
        "/run/"
        "/run/postgresql/"
        "/run//postgresql"
        "/run/../etc"
        "/run/a/./b"
        "/var/run/postgresql"
        "run/postgresql"
        "/run/a b"
        "/run/a:/etc"
        "/run/%t"
        /run/postgresql
      ];
    };
    # A path literal would copy the key into the Nix store.
    secretFile = {
      good = [ "/run/keys/wg" ];
      bad = [
        /run/keys/wg
        "run/keys/wg"
      ];
    };
  };
in
lib.concatLists [
  (lib.concatLists (
    lib.mapAttrsToList (
      name: values:
      expect "type ${name}" types.${name}.check true values.good
      ++ expect "type ${name}" types.${name}.check false values.bad
    ) typeCases
  ))
  # Every privileged prefix on every lifecycle field, named in the result.
  (lib.concatMap (
    field:
    expect "privileged phase of ${field}" (
      prefix: audit.privilegedCommandPhases { ${field} = "${prefix}/bin/true"; }
    ) [ field ] prefixes
  ) audit.commandFields)
  (expect "risk" risk true (
    map (p: "${p}/bin/true") prefixes
    ++ [
      "+/bin/true\n"
      "!/bin/true\n"
      "\"+/bin/true\""
      "\"+/bin/true\"\n"
      "\\x2b/bin/true"
      "/bin/true ; +/bin/true"
      "'!/bin/true'"
      "\"relative-executable\""
      "\"/bin/tr\\ue\""
      "/bin/true\n/bin/false"
      "/bin/true\r/bin/false"
      "\"/bin/true\" ; /bin/false"
      [
        "+/bin/true"
        "\"relative-executable\""
      ]
    ]
  ))
  (expect "risk" risk false [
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
    "'/bin/sleep' infinity\n"
    /bin/true
  ])
  # Capabilities that can leave confinement, and syntax the audit cannot read.
  (lib.concatMap
    (
      field:
      expect "${field}" (unsafe field) true [
        "13"
        "0xd"
        "0b1101"
        "0o15"
        "'CAP_NET_RAW'"
        "\"CAP_NET_ADMIN\""
        "~CAP_CHOWN"
        "CAP_NET_BIND_SERVICE\tCAP_NET_ADMIN"
        [ "CAP_NET_BIND_SERVICE CAP_NET_ADMIN" ]
        [ "CAP_SYS_ADMIN" ]
        [ "CAP_SYS_PTRACE" ]
        [ "CAP_DAC_READ_SEARCH" ]
      ]
    )
    [
      "CapabilityBoundingSet"
      "AmbientCapabilities"
    ]
  )
  (expect "CapabilityBoundingSet" (unsafe "CapabilityBoundingSet") false [
    [ "CAP_NET_BIND_SERVICE" ]
    [ "CAP_CHOWN" ]
    ""
    [ "" ]
  ])
  # The names highAssurance compares with its CAP_NET_BIND_SERVICE allowance.
  (expect "capabilities" (value: audit.capabilities { CapabilityBoundingSet = value; })
    [ "CAP_NET_BIND_SERVICE" "CAP_CHOWN" ]
    [ "'CAP_NET_BIND_SERVICE' CAP_CHOWN CAP_CHOWN" ]
  )
  # Systemd boolean strings.
  (expect "boolean" audit.boolean true [
    true
    1
    "1"
    "yes"
    "true"
    "on"
  ])
  (expect "boolean" audit.boolean false [
    false
    0
    "0"
    "no"
    "false"
    "off"
    ""
  ])
  # The effective RestrictAddressFamilies: empty or ~deny lists allow everything.
  (expect "families" families
    {
      unrestricted = true;
      risky = [ ];
    }
    [
      [ ]
      ""
      [ "~AF_INET" ]
      [ "AF_UNIX ~AF_PACKET" ]
    ]
  )
  (expect "families" families
    {
      unrestricted = false;
      risky = [
        "AF_PACKET"
        "AF_VSOCK"
        "AF_BLUETOOTH"
      ];
    }
    [
      [
        "AF_UNIX"
        "AF_NETLINK"
        "AF_PACKET"
        "AF_VSOCK AF_BLUETOOTH"
      ]
    ]
  )
  # Paths PID 1 opens or binds outside the sandbox.
  (lib.concatLists (
    lib.mapAttrsToList (key: values: expect key (hostPaths key) true values) {
      OpenFile = [
        "/run/nscd/socket:nscd"
        # systemd decodes C escapes: this is /run/nscd/socket.
        "/var/lib/\\x2e\\x2e/run/nscd/socket:nscd"
      ];
      StandardInput = [ "file:/run/systemd/resolve/io.systemd.Resolve" ];
      StandardOutput = [ "truncate:/var/lib/../../run/dbus/system_bus_socket" ];
      StandardError = [ "append:/tmp/log" ];
      BindReadOnlyPaths = [
        "/run/dbus/system_bus_socket"
        "-/run/nscd/socket"
        "/run:/hostrun"
        # /run itself, and host IPC under it.
        "/run/nscd:/x"
        "/run/docker.sock:/srv/docker.sock"
        "/run:/run"
        "/var/run:/run"
        "/nix/var/nix/daemon-socket:/srv/nix"
        "%t/user:/u"
        # /var/run is /run; /proc/<pid>/root reaches any process's files.
        "/var/run/nscd/socket:/srv/nscd"
        "/var/run/dbus/system_bus_socket:/srv/bus"
        "/run/:/srv/run"
        "/proc/1/root/run/dbus:/srv/dbus"
        "/:/host"
        # systemd removes quotes and decodes escapes.
        "\"/run/dbus/system_bus_socket\":/srv/bus"
        "-'/run/nscd/socket':/srv/nscd"
        "/run/\\x64bus/system_bus_socket:/srv/bus"
      ];
      RootDirectory = [ "/run" ];
      RootImage = [ "/var/lib/image.raw" ];
      BindPaths = [ "/run/systemd/private:/srv/private" ];
    }
  ))
  (lib.concatLists (
    lib.mapAttrsToList (key: values: expect key (hostPaths key) false values) {
      OpenFile = [ "/var/lib/app/state:state:read-only" ];
      StandardOutput = [
        "append:/var/log/app.log"
        "journal"
      ];
      BindReadOnlyPaths = [
        "/etc/ssl/certs"
        "/nix/store/x-resolv:/run/systemd/resolve/stub-resolv.conf"
        "/run/postgresql"
        # Other sources under /run: staging directories and secrets.
        "/run/postgresql:/srv/postgresql"
        "/run/staging/media:/media"
        "-/run/secrets/token:/etc/app/token"
      ];
    }
  ))
  # /run paths a service names, and which of them its private /run shows.
  (expect "runtimeReferences"
    (service: audit.runtimeReferences service.environment service.serviceConfig)
    [
      {
        field = "environment.A";
        path = "/run/a/b";
      }
      {
        field = "PIDFile";
        path = "/run/p.pid";
      }
      {
        field = "ExecStart";
        path = "/run/c";
      }
      {
        field = "ExecStart";
        path = "/run/d";
      }
    ]
    [
      {
        environment = {
          A = "/run/a/b";
          B = null;
          PATH = "/run/wrappers/bin";
        };
        serviceConfig = {
          ExecStart = [
            "-/var/run/c:%t/d /nix/store/x-run/run/e ./run/f"
            "-+/run/host-only"
          ];
          Environment = [ "PATH=/run/wrappers/bin" ];
          PIDFile = "/run/p.pid";
          EnvironmentFile = "/run/secrets/env";
          LoadCredential = "key:/run/secrets/key";
        };
      }
    ]
  )
  # Settings that would replace the private /run, in any spelling.
  (lib.concatLists (
    lib.mapAttrsToList
      (key: values: expect key (value: audit.runOverlays { ${key} = value; } != [ ]) true values)
      {
        ReadWritePaths = [
          "/run"
          "-/run/"
          "/var/run"
          "/run/."
          "%t"
          "\"/run\""
          "\"-/run\""
        ];
        ReadOnlyPaths = [ "+/run" ];
        ExecPaths = [ "/run" ];
        NoExecPaths = [ "//run//" ];
        InaccessiblePaths = [ "-/run" ];
        BindPaths = [
          "/run"
          "/srv/run:/run"
        ];
        BindReadOnlyPaths = [
          "/run:/run"
          "-/var/run:/run:rbind"
          "/x:/run/./"
        ];
      }
  ))
  (lib.concatLists (
    lib.mapAttrsToList
      (key: values: expect key (value: audit.runOverlays { ${key} = value; } != [ ]) false values)
      {
        ReadWritePaths = [
          "/run/app"
          "/runtime"
          "/var/lib/run"
        ];
        BindPaths = [ "/run:/srv/run" ];
        BindReadOnlyPaths = [ "/run/postgresql" ];
        TemporaryFileSystem = [ "/run" ];
      }
  ))
  (
    let
      visible = audit.runtimeVisible {
        RuntimeDirectory = "app other:alias";
        BindReadOnlyPaths = [
          "-/run/current-system"
          "/nix/store/x:/var/run/y"
          "\"/srv/quoted:/run/quoted\""
          "/srv/specifier:%t/specifier"
        ];
      };
    in
    expect "runtimeVisible" visible true [
      "/run/app/socket"
      "/run/alias"
      "/run/credentials/app.service/key"
      "/run/current-system/sw/bin"
      "/run/y"
      "/run/quoted"
      "/run/specifier/file"
    ]
    ++ expect "runtimeVisible" visible false [
      "/run/application"
      "/run/nscd/socket"
      "/run/x"
    ]
  )
  (expect "loginUser" (audit.loginUser accounts) true (
    map (name: as name { }) [
      "normal"
      "lingering"
      "shell"
    ]
  ))
  (expect "loginUser" (audit.loginUser accounts) false [
    (as "system" { })
    (as "high-nologin" { })
    {
      name = "unlisted";
      serviceConfig.DynamicUser = true;
    }
  ])
  (expect "privilegedGroups" (audit.privilegedGroups accounts)
    [ "wheel" ]
    [ (as "wheel-member" { }) ]
  )
  (expect "privilegedGroups" (audit.privilegedGroups accounts)
    [ "root" "docker" "kvm" ]
    [
      (as "system" {
        Group = "root";
        SupplementaryGroups = [
          "docker kvm"
          "render"
        ];
      })
    ]
  )
  (expect "privilegedGroups" (audit.privilegedGroups accounts)
    [ ]
    [ (as "system" { Group = "video"; }) ]
  )
  # Root detection, by name, uid alias, numeric uid and unit name.
  (expect "root" root true (
    map (User: { inherit User; }) [
      "root"
      "root-alias"
      "effective-root"
      "0"
      "000"
      0
    ]
    ++ [ { } ]
    ++ map dynamic [
      "root"
      "root@instance"
      "root-alias@instance"
    ]
  ))
  (expect "root" root false [
    { User = "app"; }
    (dynamic "app")
    {
      name = "app";
      DynamicUser = "yes";
    }
    (dynamic "safe@instance")
  ])
]
