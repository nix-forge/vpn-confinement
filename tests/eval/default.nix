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
      names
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

      claims =
        case: message:
        anchored (case.anchor or "") message && any (phrase: hasInfix phrase message) (case.expect or [ ]);

      caseErrors =
        name: case:
        let
          anchor = case.anchor or "";
          inWarnings = phrase: any (w: anchored anchor w && hasInfix phrase w) warnings.values;
        in
        map (phrase: "${label name}: missing failed assertion containing ${builtins.toJSON phrase}") (
          filter (phrase: !any (m: anchored anchor m && hasInfix phrase m) failed.values) (case.expect or [ ])
        )
        ++ map (phrase: "${label name}: missing warning containing ${builtins.toJSON phrase}") (
          filter (phrase: !inWarnings phrase) (case.warn or [ ])
        )
        ++ map (phrase: "${label name}: unexpected warning containing ${builtins.toJSON phrase}") (
          filter inWarnings (case.noWarn or [ ])
        );

      unclaimed = filter (
        message: !any (case: claims case message) (lib.attrValues batchCases)
      ) failed.values;
    in
    if failed == null || warnings == null then
      [ "${batchName}: the assertion or warning list failed to evaluate" ]
    else
      concatMap (name: caseErrors name batchCases.${name}) (attrNames batchCases)
      ++ map (message: "${batchName}: failed assertion not claimed by any case: ${message}") unclaimed
      ++
        optional (failed.thrown + warnings.thrown > 0)
          "${batchName}: ${
            toString (failed.thrown + warnings.thrown)
          } assertions or warnings threw during evaluation"
      ++ map (check: "${batchName}: ${check}") ((batch.check or (_: [ ])) config);

  # The Nix side writes what the Rust programs and nft read. These hold the
  # two together: a provider file next to the policy matrix, rendered below.
  fromFile = {
    name = "from-file";
    module.services.vpnConfinement.namespaces.from-file = {
      wireguard = {
        interface = "wg-file";
        configFile = "/run/keys/provider.conf";
      };
      ipv6.mode = "tunnel";
    };
  };
  policyConfig = evalConfig (policy.batch.modules ++ [ fromFile.module ]);
  results =
    import ./pure.nix {
      inherit lib;
      audit = import (module + "/vpn-confinement/service-audit.nix") { inherit lib; };
      types = import (module + "/vpn-confinement/types.nix") { inherit lib; };
    }
    ++ lib.flatten (
      mapAttrsToList runBatch (
        cases
        // {
          policy-matrix = policy.batch // {
            config = policyConfig;
          };
        }
      )
    );

  policyManifest = pkgs.writers.writeJSON "vpn-confinement-policy-matrix.json" (
    policy.manifest policyConfig
  );
  failures = pkgs.writeText "vpn-confinement-eval-failures" (
    lib.concatLines (map (failure: "FAIL: ${failure}") results)
  );
  tools = pkgs.callPackage ../tools/package.nix { };

  doctor =
    lib.findFirst (package: lib.getName package == "vpn-confinement-doctor")
      (throw "The enabled module must install vpn-confinement-doctor")
      policyConfig.environment.systemPackages;

  names = import (module + "/vpn-confinement/names.nix") { inherit lib; };
  render =
    policyConfig.systemd.services.${names.configFileUnit fromFile.name}.serviceConfig.ExecStart;
  policyFile = policyConfig.environment.etc.${names.policyFile fromFile.name}.source;
  loadPinning = policyConfig.systemd.services.${names.endpointPinningUnit fromFile.name}.script;
  common = import ../common.nix;
  providerFile = pkgs.writeText "provider.conf" ''
    ${common.providerFile "192.0.2.1"}
    [Peer]
    PublicKey = ${common.keys.b.public}
    AllowedIPs = 2001:db8:1::/64
    Endpoint = [2001:db8::1]:51820
  '';
in
pkgs.runCommand "vpn-confinement-eval"
  {
    nativeBuildInputs = [
      pkgs.nftables
      pkgs.util-linux
      tools
    ];
  }
  ''
    status=0
    cat ${failures}
    echo "evaluation cases: ${toString (length results)} failures"
    [ ! -s ${failures} ] || status=1

    # Firewall invariants over the option matrix, read back from the kernel
    # in a throwaway user and network namespace.
    unshare --user --map-root-user --net check-policy ${policyManifest} || status=1

    # The doctor reads the manifest that doctor.nix writes: 2 would mean that
    # it does not, and 1 that no namespace is up.
    code=0
    unshare --user --map-root-user --net ${lib.getExe doctor} --json >/dev/null || code=$?
    [ "$code" = 1 ] || { echo "FAIL: the doctor exits with $code"; status=1; }

    # A provider file, rendered with the settings that config-file.nix writes,
    # completes the firewall and the pinning table that nftables.nix writes.
    # Only the runtime directory moves, since nothing may write to /run here.
    mkdir -p credentials run/${fromFile.name}
    cp ${providerFile} credentials/config
    moved() { sed "s|/run/vpn-confinement|$PWD/run|g" "$1" > "$2"; }
    read -r program command settings <<< ${lib.escapeShellArg render}
    moved "$settings" settings.json
    CREDENTIALS_DIRECTORY=$PWD/credentials "$program" "$command" settings.json || status=1
    pinning=$(grep -o '/nix/store/[^ ]*-endpoint-pinning.nft' <<< ${lib.escapeShellArg loadPinning})
    moved ${policyFile} policy.nft
    moved "$pinning" pinning.nft
    unshare --user --map-root-user --net sh -c \
      'nft -f policy.nft && nft -f pinning.nft && nft list ruleset' > ruleset || status=1
    for element in 10.100.0.1 fd00:100::1 '192.0.2.1 . 51820' '2001:db8::1 . 51820'; do
      grep -qF "elements = { $element }" ruleset || { echo "FAIL: no $element in"; cat ruleset; status=1; }
    done

    [ "$status" = 0 ] && touch "$out"
    exit "$status"
  ''
