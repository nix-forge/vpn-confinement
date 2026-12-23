{
  imports = [
    ./packages.nix
    ./docs.nix
    ./checks.nix
    ./benchmarks.nix
    ./partitions.nix
  ];

  flake.nixosModules = {
    default = ../modules/vpn-confinement/default.nix;
    vpn-confinement = ../modules/vpn-confinement/default.nix;
  };
}
