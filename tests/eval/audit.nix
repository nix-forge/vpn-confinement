# The service audit's syntax classification, tested at its functions: one
# line per input, no NixOS evaluation. cases.nix keeps one case per rule to
# prove each classification reaches its assertion or warning.
{ lib, audit }:
let
  # Failures of f over values, each compared with the expected result.
  expect =
    what: f: expected: values:
    map (value: "audit: ${what} ${builtins.toJSON value} gave ${builtins.toJSON (f value)}") (
      builtins.filter (value: f value != expected) values
    );

  # Warning kinds for an ExecStart value: privileged, unverified or none.
  risk =
    command:
    map (warning: builtins.head (lib.splitString " " warning)) (
      audit.commandWarnings { ExecStart = command; }
    );
  fields = [
    "ExecCondition"
    "ExecStartPre"
    "ExecStart"
    "ExecStartPost"
    "ExecReload"
    "ExecReloadPost"
    "ExecStop"
    "ExecStopPost"
  ];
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
  families = value: audit.addressFamilies { RestrictAddressFamilies = value; };
in
lib.concatLists [
  # Every privileged prefix on every lifecycle field, named in the result.
  (lib.concatMap (
    field:
    expect "privileged phase of ${field}" (
      prefix: audit.privilegedCommandPhases { ${field} = "${prefix}/bin/true"; }
    ) [ field ] prefixes
  ) fields)
  (expect "risk" risk [ "privileged" ] (
    map (p: "${p}/bin/true") prefixes
    ++ [
      "+/bin/true\n"
      "!/bin/true\n"
    ]
  ))
  (expect "risk" risk
    [ "unverified" ]
    [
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
    ]
  )
  (expect "risk" risk
    [ ]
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
      "'/bin/sleep' infinity\n"
      /bin/true
    ]
  )
  (expect "risk" risk
    [ "privileged" "unverified" ]
    [
      [
        "+/bin/true"
        "\"relative-executable\""
      ]
    ]
  )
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
