# Checks of the units in a namespace: confined services, confined sockets, and
# units that join a namespace on their own.
{
  lib,
  config,
  # An assertion with its message.
  check,
  namespaces,
  # The LD_LIBRARY_PATH that confined services get.
  libraryPath,
}:
let
  inherit (lib)
    all
    any
    concatStringsSep
    filterAttrs
    mapAttrsToList
    optional
    optionals
    ;
  cfg = config.services.vpnConfinement;
  names = import ../names.nix { inherit lib; };
  audit = import ../service-audit.nix { inherit lib; };
  services = config.systemd.services;
  sockets = config.systemd.sockets;

  # Checks shared by services and sockets.
  attachmentChecks =
    s: settings: unit:
    let
      name = unit.vpn.namespace;
      shown = if name == null then "<unset>" else name;
    in
    [
      (check (name != null)
        "${s}.vpn.enable requires vpn.namespace, or services.vpnConfinement.defaultNamespace (set automatically when exactly one namespace is enabled)."
      )
      (check (
        name == null || cfg.namespaces ? ${name}
      ) "${s}.vpn.namespace references unknown namespace ${shown}.")
      (check (
        name == null || !(cfg.namespaces ? ${name}) || cfg.namespaces.${name}.enable
      ) "${s}.vpn.namespace references disabled namespace ${shown}.")
      (check (name == null || (unit.${settings}.NetworkNamespacePath or null) == names.netnsPath name)
        "vpn-confinement owns ${s}.${settings}.NetworkNamespacePath; leave it unset or set it to ${names.netnsPath shown}."
      )
      (check
        (lib.elem (unit.unitConfig.JoinsNamespaceOf or null) [
          null
          ""
          [ ]
        ])
        "${s}.unitConfig.JoinsNamespaceOf conflicts with vpn-confinement namespace attachment; leave it unset."
      )
    ]
    # Every profile, no exception: the private /run is what keeps host
    # sockets such as nscd out of reach.
    ++ map (
      overlay:
      check false "${s}.${settings}.${overlay.key} mounts ${overlay.entry} over the private /run that vpn-confinement gives confined services; systemd would then drop it and expose host sockets such as nscd. Bind only the paths it needs: vpn.hostRuntimePaths for host sockets, RuntimeDirectory for its own files."
    ) (audit.runOverlays (unit.${settings} or { }));

  checkService =
    unitName: service:
    let
      s = "systemd.services.${unitName}";
      name = service.vpn.namespace;
      ns = cfg.namespaces.${toString name} or null;
      enforced = ns != null && ns.servicePolicy == "enforced";
      highAssurance = ns != null && ns.securityProfile == "highAssurance";
      validated = enforced || highAssurance;
      serviceConfig = service.serviceConfig or { };
      user = serviceConfig.User or null;
      root = audit.runsAsRoot config.users.users service;
      exceptions = builtins.filter (flag: service.vpn.${flag}) (lib.attrNames audit.exceptionFlags);
      allowed = flag: !enforced && service.vpn.${flag};
      hint =
        flag:
        if enforced then
          "servicePolicy = enforced does not permit vpn.${flag}."
        else
          "Set vpn.${flag} = true to acknowledge the risk.";
      boundingSet = serviceConfig.CapabilityBoundingSet or null;
      emptyReset = value: builtins.isString value && lib.strings.trim value == "";
      clearsBoundingSet =
        emptyReset boundingSet
        || (builtins.isList boundingSet && boundingSet != [ ] && all emptyReset boundingSet);
      capabilities = audit.capabilities serviceConfig;
      extraCapabilities = lib.subtractLists [ "CAP_NET_BIND_SERVICE" ] capabilities;
      hostSockets =
        audit.unconfinedSockets services sockets unitName
        ++ audit.hostPathAccess service.vpn.sandbox serviceConfig;
      commands = audit.commandWarnings serviceConfig;
      families = audit.addressFamilies serviceConfig;
      # Module sandbox entries that the final serviceConfig lacks.
      missing = lib.concatLists (
        mapAttrsToList (
          key: entries:
          map (entry: "${key}=${entry}") (
            builtins.filter (entry: !lib.elem entry (lib.toList (serviceConfig.${key} or [ ]))) entries
          )
        ) service.vpn.sandbox
      );
      # Units outside this namespace that run as the same account: User=,
      # the DynamicUser name that template instances and User= share, or a
      # numeric User that may be the account's uid.
      account = audit.accountName service;
      sharedWith = lib.attrNames (
        filterAttrs (
          _: unit:
          (unit.enable or true)
          && !(unit.vpn.enable && unit.vpn.namespace == name)
          && (audit.accountName unit == account || audit.sharesUid config.users.users service unit)
        ) services
      );
      privatePIDs = audit.boolean (serviceConfig.PrivatePIDs or false);
      protectProc = toString (lib.last ([ "default" ] ++ lib.toList (serviceConfig.ProtectProc or [ ])));
      numericUid = audit.numericUid service;
      groups = audit.privilegedGroups config.users.users service;
      ownLibraryPath = service.environment.LD_LIBRARY_PATH or null;
      interfaces = serviceConfig.RestrictNetworkInterfaces or [ ];
      # /run paths the service names but cannot see in its private /run.
      # Host paths can only be bound read-only; a PID file or a writable
      # path belongs in the service's own RuntimeDirectory.
      hiddenRuntime = optionals (ns != null) (
        builtins.filter (reference: !audit.runtimeVisible serviceConfig reference.path) (
          audit.runtimeReferences service.environment serviceConfig
        )
      );
      writable =
        reference:
        lib.elem reference.field [
          "PIDFile"
          "ReadWritePaths"
        ];
      hiddenPaths = references: lib.unique (map (reference: reference.path) references);
      # The top-level directory of each path under /run; a file directly in
      # /run moves into a directory named after the unit.
      topLevel =
        own: path:
        let
          parts = lib.splitString "/" (lib.removePrefix "/run/" path);
        in
        if own && builtins.length parts == 1 then audit.unitUser unitName else builtins.head parts;
      suggestion =
        own: references:
        concatStringsSep " " (
          lib.unique (
            map (
              reference: builtins.toJSON (lib.optionalString (!own) "/run/" + topLevel own reference.path)
            ) references
          )
        );
      # A bind source listed again in ReadWritePaths or ReadOnlyPaths does not
      # exist in the private /run; the bind already sets the access mode.
      sources = audit.bindSources serviceConfig;
      boundAgain = builtins.filter (
        reference:
        lib.elem reference.field [
          "ReadWritePaths"
          "ReadOnlyPaths"
        ]
        && builtins.any (
          source: source == reference.path || lib.hasPrefix "${source}/" reference.path
        ) sources
      ) hiddenRuntime;
      hiddenRest = lib.subtractLists boundAgain hiddenRuntime;
      hiddenHost = builtins.filter (reference: !writable reference) hiddenRest;
      hiddenOwn = builtins.filter writable hiddenRest;
      unitPath = "systemd.services.${lib.strings.escapeNixIdentifier unitName}";
      # dns.allowHostResolverIPC is the explicit exception for resolvers.
      refusedPaths = builtins.filter audit.hostIPCOverlap service.vpn.hostRuntimePaths;
      # Validated namespaces reject these; balanced namespaces warn. An
      # exception flag allows the risk outside enforced and silences it.
      risks =
        map
          (
            risk:
            if risk ? flag then
              "${risk.message} ${hint risk.flag}"
            else
              risk.message
              + lib.optionalString validated " highAssurance and servicePolicy = enforced reject this."
          )
          (
            builtins.filter (risk: risk.when && !(risk ? flag && allowed risk.flag)) [
              {
                # Without a known namespace the module sets no families.
                when = ns != null && (families.unrestricted || families.risky != [ ]);
                message = "${s}.serviceConfig.RestrictAddressFamilies ${
                  if families.unrestricted then
                    "is empty or a ~deny list, so it allows every address family"
                  else
                    "allows ${concatStringsSep ", " families.risky}"
                }; these reach outside the namespace firewall or host-wide kernel state. Use an allow list without AF_BLUETOOTH, AF_PACKET and AF_VSOCK.";
              }
              {
                when = missing != [ ];
                message = "${s} drops vpn-confinement sandbox entries from its final serviceConfig: ${concatStringsSep ", " missing}. Add to these lists instead of replacing them with mkForce.";
              }
              {
                when = !root && numericUid != null;
                message = "${s} sets the numeric User ${toString account}, so the login-user, privileged-group and shared-account checks cannot match it to an account. Use a named account from users.users, or DynamicUser = true.";
              }
              {
                when = !root && audit.loginUser config.users.users service;
                message = "${s} runs as login user ${toString account}, whose user manager (/run/user, systemd-run --user) runs commands outside the namespace. Use DynamicUser = true or a dedicated system user.";
              }
              {
                # PrivatePIDs hides the other units' processes; shared files
                # remain, as with any shared user (documented).
                when = !root && sharedWith != [ ] && !privatePIDs;
                message = "${s} shares the account ${toString account} with units outside the namespace (${concatStringsSep ", " sharedWith}) and runs with PrivatePIDs off, so it can reach their processes, which use another network. Leave PrivatePIDs on, or give the confined service its own user.";
              }
              {
                # Without its own PID namespace the service sees the host's
                # /proc; only hidepid keeps other users' entries out of it.
                when =
                  !privatePIDs
                  && !lib.elem protectProc [
                    "invisible"
                    "ptraceable"
                    "noaccess"
                  ];
                message = "${s} runs with PrivatePIDs off and ProtectProc = \"${protectProc}\", so it can read other users' processes in /proc, including /proc/<pid>/net with the host's addresses and connections. Set ProtectProc = \"invisible\", or leave PrivatePIDs on.";
              }
              {
                when = toString (serviceConfig.PAMName or "") != "";
                message = "${s} sets PAMName, which opens a login session for its user and can start that user's manager (user@.service) outside the namespace. Remove PAMName.";
              }
              {
                when = !root && groups != [ ];
                message = "${s} runs with the privileged groups ${concatStringsSep ", " groups} (Group, SupplementaryGroups or the user's groups), which control the host or start containers outside the namespace. Remove them.";
              }
              {
                when = !validated && audit.unsafeCapabilities serviceConfig;
                flag = "allowUnsafeCapabilities";
                message = "${s} grants ${concatStringsSep ", " capabilities}; these include capabilities that can leave confinement, or syntax the check cannot read.";
              }
              {
                when = audit.boolean (serviceConfig.PermissionsStartOnly or false);
                flag = "allowPrivilegedCommands";
                message = "${s} sets PermissionsStartOnly, which runs lifecycle commands outside the sandbox. Move privileged setup into a separate trusted unit.";
              }
              {
                when = commands != [ ];
                flag = "allowPrivilegedCommands";
                message = "${s} has ${concatStringsSep "; " commands}. Use a plain executable, or a separate trusted setup unit.";
              }
              {
                when = hostSockets != [ ];
                flag = "allowHostSockets";
                message = "${s} reaches host sockets outside namespace ${toString name}: ${concatStringsSep ", " hostSockets}. Confine activation sockets to the same namespace, keep OpenFile= and Standard*=file: targets under /var/log or /var/lib, do not bind /run itself, host IPC under it or other paths the sandbox masks, write these paths without quotes, escapes or specifiers, and do not set RootDirectory or RootImage.";
              }
            ]
          );
    in
    {
      assertions =
        attachmentChecks s "serviceConfig" service
        ++ [
          (check (!audit.boolean (serviceConfig.PrivateNetwork or false))
            "${s}.serviceConfig.PrivateNetwork conflicts with vpn-confinement namespace management; leave it unset."
          )
          (check
            (
              allowed "allowRoot"
              || !(
                builtins.isString user && (lib.hasInfix "%" user || builtins.match "[^[:space:]]*" user == null)
              )
            )
            "${s} requires a literal User without systemd specifiers or whitespace for non-root validation. Set a dedicated non-root User or use DynamicUser without User."
          )
          (check (refusedPaths == [ ])
            "${s}.vpn.hostRuntimePaths includes ${concatStringsSep ", " refusedPaths}, which reaches a host resolver, service manager, container engine or network manager that acts outside the tunnel. Remove it${
              lib.optionalString (
                !highAssurance
              ) "; to accept host name resolution, set dns.allowHostResolverIPC = true on the namespace instead"
            }."
          )
          (check (service.vpn.forwardedPortVariable == null || (ns != null && ns.portForwarding.enable))
            "${s}.vpn.forwardedPortVariable needs services.vpnConfinement.namespaces.${toString name}.portForwarding.enable = true."
          )
          (check (service.vpn.forwardedPortVariable == null || !service.vpn.restrictBind)
            "${s}.vpn.restrictBind cannot allow the port of vpn.forwardedPortVariable, which is known only at run time. Set only one of them."
          )
          (check (allowed "allowRoot" || !root)
            "${s} is in namespace ${toString name} and must run non-root, because a root process can leave confinement through root-owned host files and IPC. Set serviceConfig.DynamicUser = true or a dedicated non-root serviceConfig.User. ${hint "allowRoot"}"
          )
        ]
        ++ optionals validated (map (check false) risks)
        ++ optionals enforced [
          (check (exceptions == [ ])
            "${s} has servicePolicy = enforced and rejects service exception flags: ${concatStringsSep ", " exceptions}. Remove these flags and satisfy the service checks."
          )
          (check (clearsBoundingSet && audit.systemdWords (serviceConfig.AmbientCapabilities or [ ]) == [ ])
            "${s} has servicePolicy = enforced and requires empty CapabilityBoundingSet and AmbientCapabilities. Set CapabilityBoundingSet = \"\"; an empty list omits the clearing directive. Move privileged setup into a separate trusted unit."
          )
          (check (audit.boolean (
            serviceConfig.NoNewPrivileges or false
          )) "${s} has servicePolicy = enforced and requires NoNewPrivileges = true.")
        ]
        ++ optionals (highAssurance && !enforced) [
          (check
            (
              service.vpn.allowUnsafeCapabilities
              || builtins.isString boundingSet
              || (builtins.isList boundingSet && boundingSet != [ ] && all builtins.isString boundingSet)
            )
            "${s} requires an explicit CapabilityBoundingSet assignment for highAssurance. An empty list omits the directive and leaves systemd's default bounding set. Set an empty string to clear capabilities or explicitly acknowledge the risk with vpn.allowUnsafeCapabilities in profile mode."
          )
          (check (service.vpn.allowUnsafeCapabilities || extraCapabilities == [ ])
            "${s} grants ${concatStringsSep ", " extraCapabilities}, which can undermine confinement. highAssurance allows only CAP_NET_BIND_SERVICE; remove the others or explicitly set vpn.allowUnsafeCapabilities = true."
          )
        ];

      warnings =
        optionals (!validated) risks
        ++ optional service.vpn.allowRootInHighAssurance "${s}.vpn.allowRootInHighAssurance is renamed to vpn.allowRoot, which applies in every profile; set vpn.allowRoot = true instead."
        ++
          optional (service.vpn.extraAddressFamilies != [ ])
            "${s}.vpn.extraAddressFamilies is deprecated: serviceConfig.RestrictAddressFamilies merges with the module's list, which already has AF_UNIX, AF_INET and, with ipv6.mode = \"tunnel\", AF_INET6. Move any other families there."
        ++
          optional
            (!service.vpn.allowPrivilegedCommands && lib.toList (serviceConfig.ExecStart or [ ]) == [ ])
            "${s} has no ExecStart in Nix; its command comes from a packaged unit (systemd.packages), which vpn-confinement cannot check. Review that unit's Exec and socket settings, or set vpn.allowPrivilegedCommands = true to acknowledge the risk."
        ++
          optional
            (
              ownLibraryPath != null
              && !lib.hasInfix (builtins.unsafeDiscardStringContext libraryPath) (toString ownLibraryPath)
            )
            "${s}.environment.LD_LIBRARY_PATH replaces the module's nss-systemd path, so DynamicUser and userdb names no longer resolve inside the namespace. Append ${libraryPath} to it."
        ++
          optional (hiddenHost != [ ])
            "${s} names ${concatStringsSep ", " (hiddenPaths hiddenHost)}, which it cannot see: confined services get an empty read-only /run with only their RuntimeDirectory, credentials and bound paths. If it needs that host socket or file, bind it with ${unitPath}.vpn.hostRuntimePaths = [ ${suggestion false hiddenHost} ]; and order the service after the unit that provides it, with bindsTo or partOf, so a missing or recreated directory restarts it."
        ++
          optional (boundAgain != [ ])
            "${s} lists the bind sources ${concatStringsSep ", " (hiddenPaths boundAgain)} in ReadWritePaths or ReadOnlyPaths, but they do not exist in its private /run. Remove them there: BindPaths already makes the destination writable, and BindReadOnlyPaths read-only."
        ++
          optional (hiddenOwn != [ ])
            "${s} writes ${concatStringsSep ", " (hiddenPaths hiddenOwn)} (PIDFile or ReadWritePaths), but its /run is read-only and host paths are bound read-only. Use its own runtime directory, ${unitPath}.serviceConfig.RuntimeDirectory = [ ${suggestion true hiddenOwn} ];, and keep these paths in it."
        ++
          optional (interfaces != [ ] && interfaces != "")
            "${s}.RestrictNetworkInterfaces resolves interface names in the service manager's namespace and may block VPN traffic. Use namespace nftables for network policy.";
    };

  checkSocket =
    socketName: socket:
    let
      s = "systemd.sockets.${socketName}";
      name = socket.vpn.namespace;
      target = audit.socketTarget socketName socket;
      targetName = lib.removeSuffix ".service" target;
      targetService = services.${targetName} or null;
      targetConfined = targetService != null && targetService.vpn.enable;
    in
    attachmentChecks s "socketConfig" socket
    ++ [
      (check (lib.hasSuffix ".service" target) "${s}.socketConfig.Service must reference a .service unit (got ${target}).")
      (check (targetService != null)
        "${s} references missing ${target}. Define systemd.services.${targetName} for vpn-enabled sockets."
      )
      (check targetConfined "${s}.vpn.enable requires systemd.services.${targetName}.vpn.enable = true so socket and service share the same namespace policy.")
      (check (!targetConfined || targetService.vpn.namespace == name)
        "${s}.vpn.namespace (${toString name}) must match systemd.services.${targetName}.vpn.namespace for ${lib.removeSuffix ".socket" socketName}.socket."
      )
    ];

  # Units that join a managed namespace without vpn.enable get none of the
  # module's dependencies, hardening or checks.
  managedPaths = mapAttrsToList (name: _: names.netnsPath name) namespaces;
  rawJoinWarnings =
    kind: settings: units:
    mapAttrsToList
      (
        unitName: _:
        "systemd.${kind}.${unitName} joins a vpn-confinement namespace through NetworkNamespacePath without vpn.enable, so it gets none of the module's dependencies, hardening or checks. Set systemd.${kind}.${unitName}.vpn.enable = true and vpn.namespace instead."
      )
      (
        filterAttrs (
          unitName: unit:
          !unit.vpn.enable
          && !lib.hasPrefix "vpn-confinement-" unitName
          && any (value: lib.elem value managedPaths) (
            lib.toList (unit.${settings}.NetworkNamespacePath or null)
          )
        ) units
      );
  confined = filterAttrs (_: unit: unit.vpn.enable);
  # Units of containers. Their vpn.enable is an option of the container, and
  # the advice for services would lead to a container without its checks.
  containers = mapAttrsToList (
    _: container: container.serviceName
  ) config.virtualisation.oci-containers.containers;
  containerFindings = map (
    name:
    check false "systemd.services.${name}.vpn.enable confines Podman and not the container. Set virtualisation.oci-containers.containers.<name>.vpn.enable instead."
  ) (builtins.filter (name: services.${name}.vpn.enable or false) containers);
  serviceFindings = mapAttrsToList checkService (removeAttrs (confined services) containers);
  # Without this check the setting would have no effect at all.
  portWithoutNamespace = mapAttrsToList (
    name: _:
    check false "systemd.services.${name}.vpn.forwardedPortVariable needs vpn.enable = true on the same service. A container cannot use it."
  ) (filterAttrs (_: unit: !unit.vpn.enable && unit.vpn.forwardedPortVariable != null) services);
in
{
  assertions =
    lib.concatMap (finding: finding.assertions) serviceFindings
    ++ lib.concatLists (mapAttrsToList checkSocket (confined sockets))
    ++ containerFindings
    ++ portWithoutNamespace;
  warnings =
    lib.concatMap (finding: finding.warnings) serviceFindings
    ++ rawJoinWarnings "services" "serviceConfig" services
    ++ rawJoinWarnings "sockets" "socketConfig" sockets;
}
