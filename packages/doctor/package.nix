# The diagnostic command, without a configuration: modules/vpn-confinement/doctor.nix
# wraps it with the manifest of one host. Every host builds the same package.
{ lib, rustPlatform }:
let
  inherit (lib.importTOML ./Cargo.toml) package;
in
rustPlatform.buildRustPackage {
  pname = package.name;
  inherit (package) version;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./Cargo.lock
      ./Cargo.toml
      ./src
    ];
  };
  # Crates are pinned by the lock file alone, so an update changes one file.
  cargoLock.lockFile = ./Cargo.lock;

  # Every host that enables this builds it. flake/dev/checks.nix runs the tests.
  doCheck = false;

  strictDeps = true;
  __structuredAttrs = true;

  meta = {
    inherit (package) description;
    homepage = package.repository;
    license = lib.licenses.mit;
    mainProgram = package.name;
    platforms = lib.platforms.linux;
  };
}
