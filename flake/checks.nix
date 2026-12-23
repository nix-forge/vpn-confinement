{ inputs, ... }: {
  perSystem =
    {
      lib,
      pkgs,
      config,
      system,
      ...
    }:
    let
      # Lints a Rust package, with its own sources and pinned crates.
      clippy =
        package:
        package.overrideAttrs (old: {
          pname = "${old.pname}-clippy";
          nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.clippy ];
          buildPhase = "cargo clippy --offline --all-targets -- --deny warnings";
          doCheck = false;
          installPhase = "touch $out";
          dontFixup = true;
        });

      # Everything that depends on the NixOS release: its options, systemd,
      # kernel and tools.
      onRelease =
        pkgs:
        let
          vmTest =
            file:
            pkgs.testers.runNixOSTest {
              imports = [ file ];
              defaults.virtualisation.cores = 2;
            };
        in
        {
          # Every evaluation-time property: rejections and warnings, the
          # service audit, and the firewall over the option matrix.
          eval = import ../tests/eval {
            inherit pkgs;
            inherit (pkgs) lib;
            module = ../modules;
          };
        }
        # The VM tests need KVM; they run on x86_64-linux only.
        // lib.optionalAttrs (system == "x86_64-linux") {
          vm-leaks = vmTest ../tests/vm/leaks.nix;
          vm-services = vmTest ../tests/vm/services.nix;
          vm-features = vmTest ../tests/vm/features.nix;
        };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
        {
          # Building the packages runs their unit tests.
          inherit (config.packages) doctor tunnel;
          doctor-clippy = clippy config.packages.doctor;
          tunnel-clippy = clippy config.packages.tunnel;
          test-tools-clippy = clippy (pkgs.callPackage ../tests/tools/package.nix { });

          options-doc-generation = config.packages.options-doc-json;
        }
        // onRelease pkgs
        // lib.mapAttrs' (name: lib.nameValuePair "stable-${name}") (
          onRelease inputs.nixpkgs-stable.legacyPackages.${system}
        )
      );
    };
}
