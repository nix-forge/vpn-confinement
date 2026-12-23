# Conservative static checks of confined unit definitions.
{ lib }:
let
  inherit (lib) concatStringsSep toList;
  names = import ./names.nix { inherit lib; };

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

  # The Exec settings with a command that privilegedCommand flags.
  privilegedCommandPhases =
    serviceConfig:
    builtins.filter (
      # Exec values may be paths or derivations; audit their string form.
      field:
      builtins.any (command: privilegedCommand (toString command)) (
        toList (serviceConfig.${field} or [ ])
      )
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

  # Those that Podman does not grant by default; nixpkgs names them without CAP_.
  dangerousForContainer =
    capability:
    let
      name = "CAP_${lib.removePrefix "CAP_" (lib.toUpper capability)}";
    in
    name == "CAP_ALL"
    || lib.elem name (
      lib.subtractLists [ "CAP_DAC_OVERRIDE" "CAP_SETGID" "CAP_SETUID" ] dangerousCapabilities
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
  # The path that an entry of a path setting names, as systemd reads it:
  # without prefixes and quotes, with %t as /run, and without empty and "."
  # parts.
  entryPath =
    entry:
    let
      unquoted = lib.replaceStrings [ "\"" "'" ] [ "" "" ] entry;
      plain = builtins.head (builtins.match "[-+]*(.*)" unquoted);
      expanded = if lib.hasPrefix "%t" plain then "/run" + lib.removePrefix "%t" plain else plain;
      parts = builtins.filter (part: part != "" && part != ".") (lib.splitString "/" expanded);
    in
    canonical ("/" + concatStringsSep "/" parts);
  # "source[:destination[:options]]" of BindPaths and BindReadOnlyPaths.
  parseBind =
    entry:
    let
      paths = map entryPath (lib.splitString ":" entry);
      source = builtins.head paths;
    in
    {
      inherit source;
      destination = builtins.elemAt (paths ++ [ source ]) 1;
    };
  bindKeys = [
    "BindPaths"
    "BindReadOnlyPaths"
  ];
  binds =
    serviceConfig:
    map parseBind (lib.concatMap (key: systemdWords (serviceConfig.${key} or [ ])) bindKeys);
  # Paths whose real location the check cannot read: //, . or .. parts,
  # specifiers such as %t (/run), and the quotes and C escapes systemd decodes.
  unclear = path: builtins.match ".*(//|/[.][.]?(/.*)?|[%\"'\\].*)" path != null;
  # Regular log and state files; anything else may be a host socket.
  logPath = path: builtins.match "/var/(log|lib)/.+" path != null && !unclear path;

  # Host paths under /run that act for a service outside the namespace:
  # resolvers, service and session managers, container engines, network
  # managers and namespaces. Neither vpn.hostRuntimePaths nor a bind source
  # may overlap them.
  hostIPC = map (name: "/run/${name}") [
    "systemd"
    "nscd"
    "dbus"
    "user"
    "avahi-daemon"
    "docker"
    "docker.sock"
    "containerd"
    "podman"
    "libvirt"
    "incus"
    "lxd"
    "tailscale"
    "netns"
    "wpa_supplicant"
    "NetworkManager"
    "dhcpcd"
    "resolvconf"
  ];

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
    dangerousForContainer
    ;

  inherit privilegedCommandPhases;

  # Per-service vpn options that accept a risk, with their descriptions.
  exceptionFlags = {
    allowRoot = "Allow this service to run as root. A root process can leave confinement through root-owned host files and IPC.";
    allowUnsafeCapabilities = "Allow capabilities other than CAP_NET_BIND_SERVICE. highAssurance requires this for any of them; in balanced it silences the warning about dangerous ones.";
    allowPrivilegedCommands = "Allow commands that skip the sandbox (prefix +, ! or !!, or PermissionsStartOnly) and commands that evaluation cannot check. highAssurance requires this for them; in balanced it silences the warning.";
    allowHostSockets = "Allow access to host sockets that the namespace does not control: activation sockets outside it, OpenFile=, standard streams opened from files, bind mounts of host IPC paths, RootDirectory and RootImage. highAssurance requires this for them; in balanced it silences the warning.";
  };

  # Privileged prefixes (+, !, !!) and syntax the check cannot read get one
  # message: both need a review of the command.
  commandWarnings =
    serviceConfig:
    let
      phases = privilegedCommandPhases serviceConfig;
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
        && (socket.socketConfig.NetworkNamespacePath or null) == names.netnsPath nsName;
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
  # path settings (%t is /run for system units), as { field; path; }. PID 1
  # reads EnvironmentFile and LoadCredential sources on the host and runs
  # "+" commands outside the sandbox, so they are not listed. PATH is
  # skipped: NixOS adds /run/wrappers/bin to every service.
  runtimeReferences =
    environment: serviceConfig:
    let
      sandboxed = command: !lib.hasInfix "+" (builtins.head (builtins.split "[^-@:!|+]" command));
      fields =
        lib.mapAttrsToList (name: value: {
          field = "environment.${name}";
          values = toList value;
        }) (removeAttrs environment [ "PATH" ])
        ++
          map
            (field: {
              inherit field;
              values = builtins.filter (value: field != "Environment" || !lib.hasPrefix "PATH=" value) (
                map toString (toList (serviceConfig.${field} or [ ]))
              );
            })
            [
              "Environment"
              "ReadWritePaths"
              "ReadOnlyPaths"
              "PIDFile"
              "WorkingDirectory"
            ]
        ++ map (field: {
          inherit field;
          values = builtins.filter sandboxed (map toString (toList (serviceConfig.${field} or [ ])));
        }) commandFields;
      found =
        text:
        map (match: "/run/${builtins.elemAt match 2}") (
          builtins.filter builtins.isList (
            builtins.split "(^|[^A-Za-z0-9_./])(/var/run|/run|%t)/([A-Za-z0-9_.@+-]+(/[A-Za-z0-9_.@+-]+)*)" text
          )
        );
    in
    lib.unique (
      lib.concatMap (
        entry:
        map (path: {
          inherit (entry) field;
          inherit path;
        }) (lib.concatMap (value: found (toString value)) (lib.remove null entry.values))
      ) fields
    );

  # Settings whose destination is /run itself. systemd keeps one mount per
  # path, and a bind, an access mode or a mask outranks a tmpfs, so any of
  # these replaces the private /run and leaves the host's in place.
  runOverlays =
    settings:
    let
      destination =
        key: entry: if lib.elem key bindKeys then (parseBind entry).destination else entryPath entry;
    in
    lib.concatMap
      (
        key:
        map (entry: { inherit key entry; }) (
          builtins.filter (entry: destination key entry == "/run") (systemdWords (settings.${key} or [ ]))
        )
      )
      (
        bindKeys
        ++ [
          "ReadWritePaths"
          "ReadOnlyPaths"
          "ExecPaths"
          "NoExecPaths"
          "InaccessiblePaths"
        ]
      );

  # Whether path overlaps host IPC under /run, in either direction.
  hostIPCOverlap = path: builtins.any (ipc: within ipc path || within path ipc) hostIPC;

  # Whether a mount of path shows host IPC, under /run or at one of the masks
  # of sandbox.nix. A path that the check cannot read counts.
  reachesHostIPC =
    masks: written:
    let
      path = canonical written;
    in
    unclear path
    || within "/proc" path
    || builtins.any (mask: within mask path || within path mask) (
      hostIPC ++ map (lib.removePrefix "-") masks
    );

  # The host paths that a service binds.
  bindSources = serviceConfig: map (bind: bind.source) (binds serviceConfig);

  # Whether a service sees path under its private /run: it lies in one of
  # the given bind destinations, its RuntimeDirectory or its credentials.
  runtimeVisible =
    serviceConfig: path:
    let
      visible = [
        "/run/credentials"
      ]
      ++ map (directory: "/run/${directory}") (
        lib.concatMap (lib.splitString ":") (systemdWords (serviceConfig.RuntimeDirectory or [ ]))
      )
      ++ map (bind: bind.destination) (binds serviceConfig);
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
        ++ hostIPC
        # /proc/<pid>/root and /dev/fd reach other processes' files.
        ++ [
          "/proc"
          "/dev/fd"
        ]
      );
      # A bind exposes a host IPC path when its source is /run itself, lies
      # under a masked path, or contains one and is mounted elsewhere. Other
      # sources under /run, such as secrets or staging directories, are fine.
      unmasks =
        entry:
        let
          written = canonical (builtins.head (lib.splitString ":" (lib.removePrefix "-" entry)));
          inherit (parseBind entry) source destination;
        in
        !lib.elem entry (sandbox.BindReadOnlyPaths or [ ])
        && (
          unclear written
          || source == "/run"
          || builtins.any (mask: within mask source || (within source mask && destination != source)) masked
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
