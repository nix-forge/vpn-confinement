# The libFuzzer target as a plain program: nix run .#doctor-fuzz -- -max_total_time=60
# These are the coverage flags cargo-fuzz sets. They work on a stable
# compiler, and safe Rust gains little from the sanitizers that need nightly.
{ lib, rustPlatform }:
rustPlatform.buildRustPackage {
  pname = "vpn-confinement-doctor-fuzz";
  version = "0";

  src = lib.fileset.toSource {
    root = ./..;
    fileset = lib.fileset.unions [
      ../Cargo.lock
      ../Cargo.toml
      ../src
      ./Cargo.lock
      ./Cargo.toml
      ./fuzz_targets
    ];
  };
  sourceRoot = "source/fuzz";
  cargoLock.lockFile = ./Cargo.lock;

  env.RUSTFLAGS = lib.concatStringsSep " " [
    "--cfg fuzzing"
    "-Cpasses=sancov-module"
    "-Cllvm-args=-sanitizer-coverage-level=4"
    "-Cllvm-args=-sanitizer-coverage-inline-8bit-counters"
    "-Cllvm-args=-sanitizer-coverage-pc-table"
    "-Cllvm-args=-sanitizer-coverage-trace-compares"
    "-Ccodegen-units=1"
    "-Cdebug-assertions"
    "-Coverflow-checks"
  ];
  doCheck = false;

  strictDeps = true;
  __structuredAttrs = true;

  meta = {
    description = "Fuzz how vpn-confinement-doctor reads the output of system tools";
    license = lib.licenses.mit;
    mainProgram = "inspect";
    platforms = lib.platforms.linux;
  };
}
