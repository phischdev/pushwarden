{
  description = "Warden: Freigaben für Werkzeugaufrufe (Airlock mit Patches und eigene Freigabe-App)";
  inputs.nixpkgs.url = "github:NixOS/nixpkgs/nixos-26.05";
  outputs = { self, nixpkgs }:
    let
      pkgs = nixpkgs.legacyPackages.x86_64-linux;
      airlock = import ./nix/airlock.nix { inherit pkgs; };
      renderExample = ./nix/render-example.json;
      renderExampleAirlock = ./nix/render-example-airlock.json;
    in {
      nixosModules.default = import ./nix/module.nix self;
      # Nach jedem Airlock-Update: nix flake check (Patches passen, Patch-Tests laufen)
      checks.x86_64-linux = {
        # warden render im Nix-Modul: Beispiel durch render und Airlocks Prüfung, Unit lässt sich bauen.
        render-example = airlock.renderCheck { warden = import ./nix/package.nix { inherit pkgs; quelle = self; }; wardenYaml = renderExample; providersYaml = renderExampleAirlock; };
        render-module = let sys = nixpkgs.lib.nixosSystem {
          system = "x86_64-linux";
          modules = [ self.nixosModules.default {
            boot.loader.grub.enable = false;
            fileSystems."/" = { device = "none"; fsType = "tmpfs"; };
            system.stateVersion = "26.05";
            services.warden = {
              enable = true; domain = "warden.example.com"; harmlessFile = pkgs.emptyFile;
              upstream = { network = "upstream"; address = "mcp:8080"; };
              files = { airlockEnv = "/run/a.env"; appEnv = "/run/w.env"; };
              render = { enable = true; settings = builtins.fromJSON (builtins.readFile renderExample); airlock = builtins.fromJSON (builtins.readFile renderExampleAirlock); files = { hashes = "/run/h.json"; secret = "/run/s"; }; };
            };
          } ];
        }; failed = builtins.filter (a: !a.assertion) sys.config.assertions;
        in if failed == [ ] then sys.config.systemd.units."warden-render.service".unit
          else throw (toString (map (a: a.message) failed));
        airlock-patches = airlock.patchTests;
      };
      # Go-Umgebung nur für Entwicklung und Tests, installiert nichts im System.
      devShells.x86_64-linux.default = pkgs.mkShell { packages = [ pkgs.go_1_26 pkgs.gcc pkgs.nodejs ]; };
    };
}
