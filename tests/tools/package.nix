# Programs the tests run: src/bin has one file each. Never installed on a host.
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
  cargoLock.lockFile = ./Cargo.lock;

  strictDeps = true;
  __structuredAttrs = true;

  meta = {
    inherit (package) description;
    license = lib.licenses.mit;
    platforms = lib.platforms.linux;
  };
}
