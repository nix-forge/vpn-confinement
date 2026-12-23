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

  # The name systemd gives DynamicUser without User: the unit name before
  # any @, so template instances share it.
  unitUser = name: builtins.head (lib.splitString "@" (lib.removeSuffix ".service" name));
  # The account a service runs as: User, else for DynamicUser the
  # unit-derived name, else root.
  accountName =
    service:
    let
      serviceConfig = service.serviceConfig or { };
      user = serviceConfig.User or null;
    in
    if user != null && user != "" then
      user
    else if boolean (serviceConfig.DynamicUser or false) then
      unitUser service.name
    else
      "root";
  account =
    users: service:
    lib.findFirst (account: account.name == toString (accountName service)) null (lib.attrValues users);
  # A numeric User names a uid, not an account: the checks that look up the
  # account by name cannot see it. 0 is root and checked as such.
  numericUid =
    service:
    let
      name = toString (accountName service);
    in
    if builtins.match "[0-9]+" name != null && builtins.match "0+" name == null then
      lib.toIntBase10 name
    else
      null;

  within = parent: path: path == parent || lib.hasPrefix "${lib.removeSuffix "/" parent}/" path;
  # Trailing slashes name the same path, and /var/run links to /run.
  canonical =
    path:
    let
      match = builtins.match "(.*[^/])/+" path;
      trimmed = if match == null then path else builtins.head match;
    in
    if within "/var/run" trimmed then "/run" + lib.removePrefix "/var/run" trimmed else trimmed;
  # Paths whose real location the check cannot read: //, . or .. parts,
  # specifiers such as %t (/run), and the quotes and C escapes systemd decodes.
  unclear = path: builtins.match ".*(//|/[.][.]?(/.*)?|[%\"'\\].*)" path != null;
  # Regular log and state files; anything else may be a host socket.
  logPath = path: builtins.match "/var/(log|lib)/.+" path != null && !unclear path;

  serviceMatches =
    name: service: target:
    target == "${name}.service"
    || builtins.elem target (service.aliases or [ ])
    || (lib.hasSuffix "@" name && lib.hasPrefix (lib.removeSuffix "@" name + "@") target)
    || (lib.hasInfix "@" name && target == "${builtins.head (lib.splitString "@" name)}@.service");
in
{
  inherit
    systemdWords
    socketTarget
    boolean
    unitUser
    accountName
    numericUid
    commandFields
    ;

  # Per-service vpn options that accept a risk.
  exceptionFlags = [
    "allowRoot"
    "allowUnsafeCapabilities"
    "allowPrivilegedCommands"
    "allowHostSockets"
  ];

  privilegedCommandPhases = phasesWith privilegedCommand;

  # Privileged prefixes (+, !, !!) and syntax the check cannot read get one
  # message: both need a review of the command.
  commandWarnings =
    serviceConfig:
    let
      phases = phasesWith privilegedCommand serviceConfig;
    in
    lib.optional (phases != [ ])
      "commands in ${concatStringsSep ", " phases} that the check cannot verify: a privileged prefix (+, !, !!) skips the sandbox, and quoting, separators or line breaks hide the executable";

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

  # Paths under /run that a service names in its environment, commands and
  # path settings (%t is /run for system units). PID 1 reads EnvironmentFile
  # and LoadCredential sources on the host, so they are not listed.
  runtimeReferences =
    environment: serviceConfig:
    let
      values =
        lib.attrValues environment
        ++ lib.concatMap (field: toList (serviceConfig.${field} or [ ])) (
          commandFields
          ++ [
            "Environment"
            "ReadWritePaths"
            "ReadOnlyPaths"
            "PIDFile"
            "WorkingDirectory"
          ]
        );
      found =
        text:
        map (match: "/run/${builtins.elemAt match 2}") (
          builtins.filter builtins.isList (
            builtins.split "(^|[^A-Za-z0-9_./])(/var/run|/run|%t)/([A-Za-z0-9_.@+-]+(/[A-Za-z0-9_.@+-]+)*)" text
          )
        );
    in
    lib.unique (lib.concatMap (value: found (toString value)) (builtins.filter (v: v != null) values));

  # Whether a service sees path under its private /run: it lies in one of
  # the given bind destinations, its RuntimeDirectory or its credentials.
  runtimeVisible =
    serviceConfig: path:
    let
      destination =
        entry:
        let
          parts = lib.splitString ":" (lib.removePrefix "-" entry);
        in
        canonical (builtins.elemAt (parts ++ [ (builtins.head parts) ]) 1);
      visible = [
        "/run/credentials"
      ]
      ++ map (directory: "/run/${directory}") (
        lib.concatMap (lib.splitString ":") (systemdWords (serviceConfig.RuntimeDirectory or [ ]))
      )
      ++ map destination (
        systemdWords (serviceConfig.BindPaths or [ ])
        ++ systemdWords (serviceConfig.BindReadOnlyPaths or [ ])
      );
    in
    builtins.any (parent: within parent path) visible;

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

  # Whether the service can run as uid 0. Known literal account names are
  # checked without predicting systemd's hash fallback or NSS.
  runsAsRoot =
    users: service:
    let
      name = accountName service;
    in
    name == 0
    || !(builtins.isString name || builtins.isInt name)
    || (builtins.isString name && (builtins.match "0+|root" name != null))
    || ((account users service).uid or null) == 0;

  # A login user has a user manager (/run/user/<uid>, systemd-run --user)
  # that runs commands outside the namespace.
  loginUser =
    users: service:
    let
      found = account users service;
      shell = toString (found.shell.shellPath or found.shell or "");
    in
    found != null
    && (
      found.isNormalUser
      || (found.linger or false) == true
      || (
        (found.uid or null) != null
        && found.uid >= 1000
        && builtins.match "(.*/(nologin|false))?" shell == null
      )
    );

  # Whether another unit's numeric User may be this service's uid: the
  # account's uid if known, any uid if NixOS allocates it, and the
  # DynamicUser range for an account users.users does not declare.
  sharesUid =
    users: service: other:
    let
      uid = numericUid other;
      found = account users service;
    in
    uid != null
    && (
      if found == null then
        uid >= 61184 && uid <= 65519
      else
        (found.uid or null) == null || found.uid == uid
    );

  # Groups that control the host or start containers outside the namespace.
  privilegedGroups =
    users: service:
    let
      found = account users service;
      serviceConfig = service.serviceConfig or { };
    in
    lib.unique (
      lib.intersectLists (lib.splitString " " "root wheel docker podman libvirtd lxd incus-admin kvm") (
        systemdWords (serviceConfig.Group or [ ])
        ++ systemdWords (serviceConfig.SupplementaryGroups or [ ])
        ++ lib.optionals (found != null) ([ found.group ] ++ found.extraGroups)
      )
    );

  # Host paths PID 1 opens or binds for the service outside its sandbox:
  # OpenFile= and Standard*= file targets that may be host sockets, extra
  # binds whose source overlaps a path the sandbox masks, and a root
  # directory or image, under which the sandbox's masks name other paths.
  hostPathAccess =
    sandbox: serviceConfig:
    let
      entries =
        key: keep:
        map (entry: "${key}=${entry}") (builtins.filter keep (systemdWords (serviceConfig.${key} or [ ])));
      fileTarget =
        value:
        let
          match = builtins.match "(file|append|truncate):(.*)" value;
        in
        match != null && !logPath (builtins.elemAt match 1);
      masked = map canonical (
        map (lib.removePrefix "-") (sandbox.InaccessiblePaths or [ ])
        ++ map (entry: builtins.head (lib.splitString ":" entry)) (sandbox.TemporaryFileSystem or [ ])
        # /proc/<pid>/root and /dev/fd reach other processes' files.
        ++ [
          "/proc"
          "/dev/fd"
        ]
      );
      # A bind exposes a masked path when its source lies under one, or
      # contains one and is mounted elsewhere. Deeper masks still apply to a
      # bind onto its own path.
      unmasks =
        entry:
        let
          parts = map canonical (lib.splitString ":" (lib.removePrefix "-" entry));
          source = builtins.head parts;
          target = builtins.elemAt (parts ++ [ source ]) 1;
        in
        !lib.elem entry (sandbox.BindReadOnlyPaths or [ ])
        && (
          unclear source
          || builtins.any (mask: within mask source || (within source mask && target != source)) masked
        );
    in
    entries "OpenFile" (entry: !logPath (builtins.head (lib.splitString ":" entry)))
    ++ lib.concatMap (key: entries key fileTarget) [
      "StandardInput"
      "StandardOutput"
      "StandardError"
    ]
    ++ entries "BindPaths" unmasks
    ++ entries "BindReadOnlyPaths" unmasks
    ++ entries "RootDirectory" (_: true)
    ++ entries "RootImage" (_: true);
}
