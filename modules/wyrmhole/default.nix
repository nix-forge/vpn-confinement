{ lib, ... }: {
  imports = [
    ./options.nix
    ./namespace.nix
    ./config-file.nix
    ./containers.nix
    ./port-forwarding.nix
    ./proxies.nix
    ./run.nix
    ./units.nix
    ./assertions
    ./doctor.nix
  ]
  # The names from before the project was called Wyrmhole.
  ++
    map
      (
        option:
        lib.mkRenamedOptionModule [ "services" "vpnConfinement" option ] [ "services" "wyrmhole" option ]
      )
      [
        "enable"
        "defaultNamespace"
        "namespaces"
      ];
}
