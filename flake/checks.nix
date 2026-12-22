_: {
  perSystem =
    {
      lib,
      pkgs,
      config,
      ...
    }:
    let
      module = ../modules;
      evalPkgs = import pkgs.path { inherit (pkgs.stdenv.hostPlatform) system; };
      vmTest =
        file:
        pkgs.testers.runNixOSTest {
          imports = [ file ];
          defaults.virtualisation.cores = 2;
        };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
        {
          # Every evaluation-time property: rejections, unit wiring and the
          # firewall over the option matrix.
          eval = import ../tests/eval {
            inherit lib module;
            pkgs = evalPkgs;
          };

          doctor = pkgs.runCommand "vpn-confinement-doctor-tests" { nativeBuildInputs = [ pkgs.python3 ]; } ''
            cp -r ${../modules} modules
            mkdir -p tests/eval
            cp ${../tests/eval/test_doctor.py} tests/eval/test_doctor.py
            python tests/eval/test_doctor.py
            touch "$out"
          '';

          options-doc-generation = config.packages.options-doc-markdown;
        }
        # The VM tests need KVM; they run on x86_64-linux only.
        // lib.optionalAttrs (pkgs.stdenv.hostPlatform.system == "x86_64-linux") {
          vm-leaks = vmTest ../tests/vm/leaks.nix;
          vm-services = vmTest ../tests/vm/services.nix;
        }
      );
    };
}
