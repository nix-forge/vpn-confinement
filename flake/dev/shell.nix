{
  perSystem = { pkgs, config, ... }: {
    devShells.default =
      let
        inherit (config.pre-commit.settings) shellHook enabledPackages;
      in
      pkgs.mkShellNoCC {
        inherit shellHook;
        env.RUST_SRC_PATH = pkgs.rustPlatform.rustLibSrc;
        packages =
          enabledPackages
          ++ [ config.pre-commit.settings.package ]
          ++ (with pkgs; [
            nh
            just
            nixd
            bun
            bashInteractive

            cargo
            clippy
            rust-analyzer
            rustc
            rustfmt
            stdenv.cc
          ]);
      };
  };
}
