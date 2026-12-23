{ inputs, ... }: {
  imports = [ inputs.flake-parts.flakeModules.partitions ];

  partitionedAttrs = {
    checks = "dev";
    devShells = "dev";
    formatter = "dev";
  };

  partitions.dev = {
    # The nested flake keeps development-only inputs out of the consumer lock graph.
    # Supply source metadata directly. Re-copying this nested source through
    # flake-compat's path branch fails with Determinate Nix lazy trees.
    # Its nixpkgs is only for the other development inputs: these inputs replace
    # those of the main flake, and the checks must run on the nixpkgs that the
    # main lock file names.
    extraInputs =
      removeAttrs
        (import (inputs.flake-parts.outPath + "/vendor/flake-compat") { src.outPath = ./dev; })
        .outputs.inputs
        [ "nixpkgs" ];
    module.imports = [ ./dev ];
  };
}
