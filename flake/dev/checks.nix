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
      # The package with its unit tests, which hosts that build it skip.
      unitTests = package: package.overrideAttrs { doCheck = true; };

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
          eval = import ../../tests/eval {
            inherit pkgs;
            inherit (pkgs) lib;
            module = ../../modules;
          };
        }
        # The VM tests need KVM; they run on x86_64-linux only.
        // lib.optionalAttrs (system == "x86_64-linux") {
          vm-leaks = vmTest ../../tests/vm/leaks.nix;
          vm-services = vmTest ../../tests/vm/services.nix;
          vm-config-file = vmTest ../../tests/vm/config-file.nix;
          vm-ports = vmTest ../../tests/vm/ports.nix;
          vm-port-forwarding = vmTest ../../tests/vm/port-forwarding.nix;
          vm-containers = vmTest ../../tests/vm/containers.nix;
          vm-desktop = vmTest ../../tests/vm/desktop.nix;
        };
    in
    {
      checks = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux (
        {
          doctor = unitTests config.packages.doctor;
          doctor-clippy = clippy config.packages.doctor;
          config-file = unitTests config.packages.config-file;
          config-file-clippy = clippy config.packages.config-file;
          port-forwarding = unitTests config.packages.port-forwarding;
          port-forwarding-clippy = clippy config.packages.port-forwarding;
          test-tools-clippy = clippy (pkgs.callPackage ../../tests/tools/package.nix { });

          options-doc-generation = config.packages.options-doc-json;
        }
        // onRelease pkgs
        // lib.mapAttrs' (name: lib.nameValuePair "stable-${name}") (
          onRelease inputs.nixpkgs-stable.legacyPackages.${system}
        )
      );
    };
}
