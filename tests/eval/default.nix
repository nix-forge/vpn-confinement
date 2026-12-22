# Every evaluation-time property of the module, built as one check.
#
# Each batch in cases.nix is one NixOS evaluation. Every case in a batch
# names an anchor (usually the option path of the thing under test) and the
# key phrases its failed assertions must contain. A batch passes when every
# expected failure is present and every failure is claimed by a case, so no
# unrelated failure can explain a rejection. Matching uses short phrases, not
# full sentences, so message wording can improve without breaking tests.
{
  pkgs,
  lib,
  module,
}:
let
  inherit (builtins)
    any
    attrNames
    deepSeq
    filter
    length
    tryEval
    ;
  inherit (lib)
    concatMap
    hasInfix
    mapAttrsToList
    optional
    optionals
    ;

  testPublicKey = "82mHWUiLcZUtgHut8zeEdb9Phu4AMg3b1vU6uQo2IT4=";

  # One namespace with its WireGuard interface. ns and wg are merged
  # recursively over working defaults, so a case states only what it changes.
  mkNamespace =
    {
      name,
      interface,
      ns ? { },
      wg ? { },
    }:
    {
      services.vpnConfinement.namespaces.${name} = lib.recursiveUpdate {
        enable = true;
        wireguard.interface = interface;
        dns.servers = [ "10.64.0.1" ];
      } ns;
      networking.wireguard.interfaces.${interface} = lib.recursiveUpdate {
        privateKeyFile = "/run/keys/${interface}";
        ips = [ "10.64.0.2/32" ];
        peers = [
          {
            publicKey = testPublicKey;
            endpoint = "192.0.2.1:51820";
            allowedIPs = [ "0.0.0.0/0" ];
          }
        ];
      } wg;
    };

  # A confined service in namespace vpnapps unless the case says otherwise.
  mkService = name: settings: {
    systemd.services.${name} = lib.recursiveUpdate {
      vpn = {
        enable = true;
        namespace = "vpnapps";
      };
      serviceConfig = {
        DynamicUser = true;
        ExecStart = "${pkgs.coreutils}/bin/sleep infinity";
      };
    } settings;
  };

  base = {
    imports = [ module ];
    boot.loader.grub.enable = false;
    fileSystems."/" = {
      device = "none";
      fsType = "tmpfs";
    };
    system.stateVersion = "26.05";
    services.vpnConfinement.enable = true;
  };

  evalConfig =
    modules:
    (import (pkgs.path + "/nixos/lib/eval-config.nix") {
      inherit (pkgs.stdenv.hostPlatform) system;
      inherit pkgs;
      modules = [ base ] ++ modules;
    }).config;

  cases = import ./cases.nix {
    inherit
      pkgs
      lib
      mkNamespace
      mkService
      ;
  };
  policy = import ./policy.nix { inherit lib mkNamespace mkService; };

  # A message belongs to a case when it names the anchor followed by a
  # separator, so "probe" never claims messages about "probe2".
  anchored =
    anchor: message:
    anchor == ""
    || hasInfix "${anchor} " message
    || hasInfix "${anchor}." message
    || hasInfix "${anchor};" message
    || lib.hasSuffix anchor message;

  # Evaluate every element on its own. A type error in one definition then
  # cannot hide the result of an unrelated assertion.
  collect =
    items: select:
    let
      spine = tryEval (deepSeq (length items) items);
      results = map (
        item:
        tryEval (
          let
            value = select item;
          in
          deepSeq value value
        )
      ) items;
    in
    if !spine.success then
      null
    else
      {
        values = filter (value: value != null) (
          map (result: result.value) (filter (result: result.success) results)
        );
        thrown = length (filter (result: !result.success) results);
      };

  runBatch =
    batchName: batch:
    let
      batchCases = batch.cases or { };
      config =
        batch.config
          or (evalConfig ((batch.modules or [ ]) ++ mapAttrsToList (_: case: case.module or { }) batchCases));
      failed = collect config.assertions (item: if item.assertion then null else item.message);
      warnings = collect config.warnings (item: item);
      label = name: "${batchName}/${name}";

      # A rejected option value may fail at its type instead of an assertion.
      typeRejected = lib.mapAttrs (
        _: case: case ? option && !(tryEval (deepSeq (lib.getAttrFromPath case.option config) true)).success
      ) batchCases;
      anyTypeRejected = any (name: typeRejected.${name}) (attrNames batchCases);

      claims =
        name: case: message:
        anchored (case.anchor or "") message
        && (typeRejected.${name} || any (phrase: hasInfix phrase message) (case.expect or [ ]));

      caseErrors =
        name: case:
        let
          anchor = case.anchor or "";
          inWarnings = phrase: any (w: anchored anchor w && hasInfix phrase w) warnings.values;
        in
        optionals (!typeRejected.${name}) (
          map (phrase: "${label name}: missing failed assertion containing ${builtins.toJSON phrase}") (
            filter (phrase: !any (m: anchored anchor m && hasInfix phrase m) failed.values) (case.expect or [ ])
          )
        )
        ++ map (phrase: "${label name}: missing warning containing ${builtins.toJSON phrase}") (
          filter (phrase: !inWarnings phrase) (case.warn or [ ])
        )
        ++ map (phrase: "${label name}: unexpected warning containing ${builtins.toJSON phrase}") (
          filter inWarnings (case.noWarn or [ ])
        )
        ++ optional (
          typeRejected.${name} && !(case ? expect)
        ) "${label name}: accepted case failed at its option type";

      unclaimed = filter (
        message: !any (name: claims name batchCases.${name} message) (attrNames batchCases)
      ) failed.values;
    in
    if failed == null || warnings == null then
      # Only a definition rejected by its type can explain this; every case
      # must then be one.
      concatMap (
        name:
        optional (
          !typeRejected.${name}
        ) "${label name}: unverifiable, the assertion or warning list failed to evaluate"
      ) (attrNames batchCases)
      ++ optional (batchCases == { }) "${batchName}: the assertion or warning list failed to evaluate"
    else
      concatMap (name: caseErrors name batchCases.${name}) (attrNames batchCases)
      ++ map (message: "${batchName}: failed assertion not claimed by any case: ${message}") unclaimed
      ++
        optional (failed.thrown + warnings.thrown > 0 && !anyTypeRejected)
          "${batchName}: ${
            toString (failed.thrown + warnings.thrown)
          } assertions or warnings threw during evaluation"
      ++ optionals (batch.accepted or false) (wiringErrors batchName config)
      ++ map (check: "${batchName}: ${check}") ((batch.check or (_: [ ])) config);

  # Unit wiring every accepted configuration must have, whatever its options.
  wiring =
    config:
    let
      cfg = config.services.vpnConfinement;
      enabled = lib.filterAttrs (_: ns: ns.enable) cfg.namespaces;
      units = config.systemd.services;
      nsOf = unit: if unit.vpn.namespace != null then unit.vpn.namespace else cfg.defaultNamespace;
      netnsUnit = name: "vpn-confinement-netns@${name}.service";
      wgUnit = name: "wireguard-${cfg.namespaces.${name}.wireguard.interface}.service";
      boundTo = unit: dep: builtins.elem dep unit.after && builtins.elem dep unit.bindsTo;
      confined = lib.filterAttrs (_: unit: unit.enable && unit.vpn.enable);

      unitChecks =
        kind: pathOf: name: unit:
        let
          ns = nsOf unit;
          where = "systemd.${kind}.${name}";
          nsCfg = cfg.namespaces.${ns};
          resolverIsolated = !nsCfg.dns.allowHostResolverIPC;
          mounts = unit.serviceConfig.BindReadOnlyPaths or [ ];
          mounted = target: any (entry: lib.hasSuffix ":${target}" entry) mounts;
          dnsMounts = mounted "/etc/resolv.conf" && mounted "/etc/nsswitch.conf";
        in
        optional (pathOf unit != "/run/netns/${ns}") "${where} is not in /run/netns/${ns}"
        ++ optional (!boundTo unit (netnsUnit ns)) "${where} lacks After+BindsTo on ${netnsUnit ns}"
        ++ optional (!boundTo unit (wgUnit ns)) "${where} lacks After+BindsTo on ${wgUnit ns}"
        ++ optional ((unit.unitConfig.JoinsNamespaceOf or [ ]) != [ ]) "${where} sets JoinsNamespaceOf"
        ++ optionals (kind == "services" && resolverIsolated) (
          # Both DNS modes keep the namespace resolver files.
          optional (!dnsMounts) "${where} lacks the namespace resolver mounts"
        )
        ++ optionals (kind == "services" && unit.vpn.restrictBind) (
          let
            allow = unit.serviceConfig.SocketBindAllow or [ ];
            declared =
              map (port: "tcp:${toString port}") (nsCfg.publishToHost.tcp ++ nsCfg.ingress.fromTunnel.tcp)
              ++ map (port: "udp:${toString port}") nsCfg.ingress.fromTunnel.udp;
          in
          optional (
            !builtins.elem "any" (unit.serviceConfig.SocketBindDeny or [ ])
          ) "${where} restrictBind does not deny unlisted binds"
          ++
            optional (lib.sort lib.lessThan (lib.unique allow) != lib.sort lib.lessThan (lib.unique declared))
              "${where} restrictBind allows ${builtins.toJSON allow}, declared ingress is ${builtins.toJSON declared}"
        );

      namespaceChecks =
        name: ns:
        let
          wg = ns.wireguard.interface;
          wgService = units."wireguard-${wg}";
          pinUnit = "vpn-confinement-endpoint-pinning@${name}.service";
          pin = units."vpn-confinement-endpoint-pinning@${name}";
          birthplace = ns.wireguard.socketNamespace;
          managedBirthplace =
            birthplace != null && birthplace != "init" && builtins.hasAttr birthplace enabled;
        in
        optional (
          !boundTo wgService (netnsUnit name)
        ) "wireguard-${wg} lacks After+BindsTo on ${netnsUnit name}"
        ++ optional (
          config.networking.wireguard.interfaces.${wg}.interfaceNamespace != name
        ) "networking.wireguard.interfaces.${wg}.interfaceNamespace is not ${name}"
        ++ optionals ns.wireguard.endpointPinning.enable (
          optional (!boundTo wgService pinUnit) "wireguard-${wg} lacks After+BindsTo on ${pinUnit}"
          ++ optional (
            birthplace != null
            && birthplace != "init"
            && (pin.serviceConfig.NetworkNamespacePath or null) != "/run/netns/${birthplace}"
          ) "${pinUnit} does not run in socket namespace ${birthplace}"
          ++ optional (
            managedBirthplace && !boundTo pin (netnsUnit birthplace)
          ) "${pinUnit} lacks After+BindsTo on ${netnsUnit birthplace}"
        )
        ++ optional (
          managedBirthplace && !boundTo wgService (netnsUnit birthplace)
        ) "wireguard-${wg} lacks After+BindsTo on ${netnsUnit birthplace}";
    in
    lib.flatten [
      (mapAttrsToList (unitChecks "services" (unit: unit.serviceConfig.NetworkNamespacePath or null)) (
        confined units
      ))
      (mapAttrsToList (unitChecks "sockets" (unit: unit.socketConfig.NetworkNamespacePath or null)) (
        confined config.systemd.sockets
      ))
      (mapAttrsToList namespaceChecks enabled)
    ];

  wiringErrors = batchName: config: map (message: "${batchName}: wiring: ${message}") (wiring config);

  policyConfig = evalConfig policy.batch.modules;
  results = lib.flatten (
    mapAttrsToList runBatch (
      cases
      // {
        policy-matrix = policy.batch // {
          config = policyConfig;
        };
      }
    )
  );

  policyManifest = pkgs.writeText "vpn-confinement-policy-matrix.json" (
    builtins.toJSON (policy.manifest policyConfig)
  );

  doctor =
    lib.findFirst (package: lib.getName package == "vpn-confinement-doctor")
      (throw "The enabled module must install vpn-confinement-doctor")
      policyConfig.environment.systemPackages;
in
pkgs.runCommand "vpn-confinement-eval"
  {
    nativeBuildInputs = [
      pkgs.nftables
      pkgs.python3
      pkgs.util-linux
    ];
    failures = builtins.toJSON results;
    passAsFile = [ "failures" ];
  }
  ''
    status=0
    python3 - "$failuresPath" <<'PY' || status=1
    import json, sys
    failures = json.load(open(sys.argv[1]))
    for failure in failures:
        print("FAIL:", failure)
    print(f"evaluation cases: {len(failures)} failures")
    sys.exit(1 if failures else 0)
    PY

    # Firewall invariants over the option matrix, then a kernel syntax and
    # semantics check of each rendered policy in a throwaway network namespace.
    python3 ${./check_policy.py} ${policyManifest} || status=1

    # The installed diagnostics command must be complete and runnable.
    program=${lib.getExe doctor}
    if [ "$(grep -c '^#!' "$program")" != 1 ] || grep -E '@(manifest|ip|nft|wg|systemctl)@' "$program"; then
      echo "FAIL: vpn-confinement-doctor contains an unsubstituted placeholder" >&2
      status=1
    fi
    "$program" --help | grep -q usage: || status=1

    [ "$status" = 0 ] && touch "$out"
    exit "$status"
  ''
