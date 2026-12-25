{
  description = "Warden: approvals for tool calls (Airlock with patches and an approval app)";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  outputs = { self, nixpkgs }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
      inherit (nixpkgs) lib;
      airlock = import ./nix/airlock.nix { inherit pkgs; };
      warden = import ./nix/package.nix { inherit pkgs; repo = self; };
      system = import ./nix/system.nix { inherit self nixpkgs pkgs; };
      renderExample = ./nix/render-example.json;
      renderExampleAirlock = ./nix/render-example-airlock.json;
      loginExampleAirlock = ./nix/login-example-airlock.json;
    in {
      nixosModules.default = import ./nix/module.nix self;
      # After every Airlock update: nix flake check (the patches apply, their tests run)
      checks.x86_64-linux = {
        # warden render in the module: the example goes through render and Airlock's check, the unit builds.
        render-example = airlock.renderCheck { inherit warden; wardenYaml = renderExample; providersYaml = renderExampleAirlock; };
        render-module = system.renderUnit renderExampleAirlock { };
        # Login modules together with render: the combination from login/README.md
        login-render = airlock.renderCheck { inherit warden; wardenYaml = renderExample; providersYaml = loginExampleAirlock; };
        login-module = system.renderUnit loginExampleAirlock system.login;
        # The protection of the login networks is a firewall rule: without the firewall there must be no system.
        login-needs-firewall =
          let messages = system.failed (system.config loginExampleAirlock { imports = [ system.login ]; networking.firewall.enable = false; });
          in assert lib.assertMsg (lib.length messages == 1 && lib.hasInfix "networking.firewall.enable" (lib.head messages))
            "login without firewall must fail with exactly one message, got: ${toString messages}";
          pkgs.emptyFile;
        # A changed file means a new image tag, and compose.yaml gets it. A forgotten tag would leave the old gateway running.
        image-tag = pkgs.runCommand "warden-image-tag" {
          compose = (system.config renderExampleAirlock { }).environment.etc."realms/warden/compose.yaml".source;
          # the same file name with different content
          one = import ./nix/image-tag.nix { inherit lib; } ./login [ "package.json" ];
          two = import ./nix/image-tag.nix { inherit lib; } ./realm/probe [ "package.json" ];
        } ''
          [ "$one" != "$two" ]
          grep -E 'image: warden-airlock:[0-9a-f]{7}-[0-9a-f]{12}$' $compose
          grep -E 'image: warden-probe:[0-9a-f]{12}$' $compose
          if grep -nE '@[A-Za-z]+@' $compose; then echo "placeholder left in compose.yaml"; exit 1; fi
          touch $out
        '';
        airlock-patches = airlock.patchTests;
      };
      # Go for development and tests only; installs nothing in the system.
      devShells.x86_64-linux.default = pkgs.mkShell { packages = [ pkgs.go_1_26 pkgs.gcc pkgs.nodejs ]; };
    };
}
