# Conservative static checks of confined unit definitions.
{ lib }:
let
  inherit (lib) concatStringsSep toList;

  systemdWords =
    value:
    lib.concatMap (
      item:
      builtins.filter (word: builtins.isString word && word != "") (builtins.split "[[:space:]]+" item)
    ) (map toString (toList value));

  privilegedCommand =
    command:
    let
      # A final line ending from a generated Exec setting is whitespace, not
      # another command. Internal line endings remain rejected below.
      normalized = lib.strings.trimWith { end = true; } command;
      plain = builtins.match "^[[:space:]]*[-@:|]*[/A-Za-z0-9_][A-Za-z0-9_./-]*([[:space:]].*)?$" normalized;
      # Only literal absolute paths with the same safe path alphabet as plain
      # commands. No escapes, expansions, embedded quotes or quoted prefixes.
      quoted = builtins.match "^[[:space:]]*(\"/[A-Za-z0-9_./-]+\"|'/[A-Za-z0-9_./-]+')([[:space:]].*)?$" normalized;
      multiple = builtins.match ".*[[:space:]];([[:space:]].*)?$" normalized != null;
    in
    normalized != ""
    && (
      (plain == null && quoted == null)
      || multiple
      || lib.hasInfix "\n" normalized
      || lib.hasInfix "\r" normalized
    );

  # Encoded or quoted prefixes are not reinterpreted as executable syntax.
  commandRisk =
    command:
    if !privilegedCommand command then
      null
    else if builtins.match "^[[:space:]]*[-@:|+!]*[+!].*$" command != null then
      "privileged"
    else
      "unverified";

  commandFields = [
    "ExecCondition"
    "ExecStartPre"
    "ExecStart"
    "ExecStartPost"
    "ExecReload"
    "ExecReloadPost"
    "ExecStop"
    "ExecStopPost"
  ];

  phasesWith =
    predicate: serviceConfig:
    builtins.filter (
      # Exec values may be paths or derivations; audit their string form.
      field: builtins.any (command: predicate (toString command)) (toList (serviceConfig.${field} or [ ]))
    ) commandFields;

  boolean =
    value:
    if builtins.isBool value then
      value
    else
      lib.elem value [
        1
        "1"
        "yes"
        "true"
        "on"
      ];
  knownBoolean =
    value:
    builtins.isBool value
    || lib.elem value [
      0
      1
      "0"
      "1"
      "yes"
      "no"
      "true"
      "false"
      "on"
      "off"
      ""
    ];

  socketTarget =
    name: socket:
    let
      configured = lib.last ([ null ] ++ toList (socket.socketConfig.Service or null));
      accept = lib.last ([ false ] ++ toList (socket.socketConfig.Accept or false));
    in
    if configured != null && configured != "" then
      configured
    else if !knownBoolean accept then
      "<unknown-socket-target>"
    else
      "${name}${lib.optionalString (boolean accept) "@"}.service";

  capabilities =
    serviceConfig:
    lib.unique (
      map (lib.replaceStrings [ "\"" "'" ] [ "" "" ]) (
        systemdWords (serviceConfig.CapabilityBoundingSet or "")
        ++ systemdWords (serviceConfig.AmbientCapabilities or [ ])
      )
    );
  # Capabilities that can leave confinement: tracing or signalling host
  # processes, changing identity, raw or administrative network access,
  # kernel code and bypassing file permissions.
  dangerousCapabilities = map (name: "CAP_${name}") (
    lib.splitString " " "BPF DAC_OVERRIDE DAC_READ_SEARCH NET_ADMIN NET_RAW PERFMON SETGID SETUID SYS_ADMIN SYS_MODULE SYS_PTRACE SYS_RAWIO"
  );

  serviceMatches =
    name: service: target:
    target == "${name}.service"
    || builtins.elem target (service.aliases or [ ])
    || (lib.hasSuffix "@" name && lib.hasPrefix (lib.removeSuffix "@" name + "@") target)
    || (lib.hasInfix "@" name && target == "${builtins.head (lib.splitString "@" name)}@.service");
in
{
  inherit systemdWords socketTarget boolean;

  privilegedCommandPhases = phasesWith privilegedCommand;

  commandWarnings =
    serviceConfig:
    let
      privileged = phasesWith (command: commandRisk command == "privileged") serviceConfig;
      unverified = phasesWith (command: commandRisk command == "unverified") serviceConfig;
    in
    lib.optionals (privileged != [ ]) [
      "privileged command prefixes (+/!/!!) in ${concatStringsSep ", " privileged}; these prefixes change systemd privilege or sandbox handling"
    ]
    ++ lib.optionals (unverified != [ ]) [
      "unverified executable syntax in ${concatStringsSep ", " unverified}; the conservative check cannot verify this executable syntax, command separators, or internal line breaks. This does not confirm a privileged prefix or a confinement bypass"
    ];

  # Activation or inherited sockets of a service that are not confined to the
  # service's namespace, plus Sockets= references that name no known socket.
  unconfinedSockets =
    services: sockets: name:
    let
      service = services.${name};
      nsName = service.vpn.namespace;
      explicit = systemdWords (service.serviceConfig.Sockets or [ ]);
      associated = lib.attrNames (
        lib.filterAttrs (
          socketName: socket:
          let
            target = socketTarget socketName socket;
          in
          (socket.enable or true)
          && (
            serviceMatches name service target
            || builtins.match "[A-Za-z0-9_.@:-]+[.]service" target == null
            || builtins.elem "${socketName}.socket" explicit
            || builtins.any (alias: builtins.elem alias explicit) (socket.aliases or [ ])
          )
        ) sockets
      );
      known =
        unit:
        builtins.any (
          socketName:
          unit == "${socketName}.socket" || builtins.elem unit (sockets.${socketName}.aliases or [ ])
        ) (lib.attrNames sockets);
      confined =
        socketName:
        let
          socket = sockets.${socketName};
        in
        nsName != null
        && (socket.vpn.enable or false)
        && socket.vpn.namespace == nsName
        && (socket.socketConfig.NetworkNamespacePath or null) == "/run/netns/${nsName}";
    in
    lib.unique (
      map (socketName: "${socketName}.socket") (
        builtins.filter (socketName: !confined socketName) associated
      )
      ++ builtins.filter (unit: !known unit) explicit
    );

  # Capability names from CapabilityBoundingSet and AmbientCapabilities.
  inherit capabilities;

  # Balanced profile: capabilities that can leave confinement, and
  # numeric, inverted or escaped forms that the audit cannot read.
  unsafeCapabilities =
    serviceConfig:
    builtins.any (
      cap: builtins.elem cap dangerousCapabilities || builtins.match "CAP_[A-Z0-9_]+" cap == null
    ) (capabilities serviceConfig);

  # The effective RestrictAddressFamilies. An empty value or a ~deny list
  # leaves every family available.
  addressFamilies =
    serviceConfig:
    let
      words = systemdWords (serviceConfig.RestrictAddressFamilies or [ ]);
    in
    {
      unrestricted = words == [ ] || builtins.any (lib.hasPrefix "~") words;
      risky = lib.intersectLists (lib.splitString " " "AF_BLUETOOTH AF_PACKET AF_VSOCK") words;
    };

  # Whether the service can run as uid 0. DynamicUser reuses a static account
  # with the unit-derived name when User is absent, so known literal account
  # names are checked without predicting systemd's hash fallback or NSS.
  runsAsRoot =
    users: service:
    let
      serviceConfig = service.serviceConfig or { };
      user = serviceConfig.User or null;
      unset = user == null || user == "";
      rootAccount =
        name:
        name == "root"
        || builtins.any (account: account.name == name && (account.uid or null) == 0) (
          lib.attrValues users
        );
      implicitUser = builtins.head (lib.splitString "@" (lib.removeSuffix ".service" service.name));
      implicitRoot =
        builtins.match "[A-Za-z_][A-Za-z0-9_-]*" implicitUser != null && rootAccount implicitUser;
    in
    if unset then
      !boolean (serviceConfig.DynamicUser or false) || implicitRoot
    else
      user == 0
      || !(builtins.isString user || builtins.isInt user)
      || (builtins.isString user && (builtins.match "0+" user != null || rootAccount user));
}
