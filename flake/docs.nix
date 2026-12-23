_: {
  perSystem =
    {
      lib,
      pkgs,
      system,
      ...
    }:
    let
      eval = import (pkgs.path + "/nixos/lib/eval-config.nix") {
        inherit system pkgs;
        modules = [
          ../modules
          { system.stateVersion = lib.trivial.release; }
        ];
      };

      optionPrefixes = [
        "services.vpnConfinement"
        "systemd.services.<name>.vpn"
        "systemd.sockets.<name>.vpn"
        "virtualisation.oci-containers.containers.<name>.vpn"
      ];

      includeOption = optionName: builtins.any (prefix: lib.hasPrefix prefix optionName) optionPrefixes;

      transformDeclaration =
        declaration:
        let
          declarationString = toString declaration;
          localPathMatch = builtins.match ".*(modules/vpn-confinement/.*\\.nix)" declarationString;
        in
        if localPathMatch == null then
          declarationString
        else
          {
            name = builtins.head localPathMatch;
            url = "${repoBlobBase}/${builtins.head localPathMatch}";
          };

      transformOptions =
        option:
        option
        // {
          visible = option.visible && includeOption option.name;
          declarations = map transformDeclaration (option.declarations or [ ]);
        };

      optionsDoc = pkgs.nixosOptionsDoc {
        inherit (eval) options;
        inherit transformOptions;
      };

      repoBlobBase = "https://github.com/nix-forge/vpn-confinement/blob/main";
    in
    {
      packages = lib.optionalAttrs pkgs.stdenv.hostPlatform.isLinux {
        options-doc-json = optionsDoc.optionsJSON;
      };
    };
}
