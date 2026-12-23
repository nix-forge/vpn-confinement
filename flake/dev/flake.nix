{
  description = "Development-only inputs for vpn-confinement";

  inputs = {
    # For the inputs below only. The checks use the main flake's nixpkgs.
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    # The stable release that the checks named stable-* run on.
    nixpkgs-stable.url = "github:NixOS/nixpkgs/nixos-26.11";

    git-hooks-nix = {
      url = "github:cachix/git-hooks.nix";
      inputs = {
        nixpkgs.follows = "nixpkgs";
        flake-compat.follows = "flake-compat";
      };
    };

    treefmt-nix = {
      url = "github:numtide/treefmt-nix";
      inputs.nixpkgs.follows = "nixpkgs";
    };

    flake-compat = {
      url = "github:NixOS/flake-compat";
      flake = false;
    };
  };

  outputs = _: { };
}
