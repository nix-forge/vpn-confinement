_: {
  perSystem = { lib, pkgs, ... }: {
    packages = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
      # Without a manifest; the module installs it with the host's own.
      doctor = pkgs.callPackage ../packages/doctor/package.nix { };
      doctor-fuzz = pkgs.callPackage ../packages/doctor/fuzz/package.nix { };
      # Reads provider files for wireguard.configFile.
      config-file = pkgs.callPackage ../packages/config-file/package.nix { };
    };
  };
}
