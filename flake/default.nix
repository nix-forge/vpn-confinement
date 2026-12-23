{
  imports = [
    ./packages.nix
    ./docs.nix
    ./benchmarks.nix
    ./partitions.nix
  ];

  flake.nixosModules = {
    default = ../modules;
    vpn-confinement = ../modules;
  };
}
