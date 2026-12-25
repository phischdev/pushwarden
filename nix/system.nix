# A NixOS system with the module and render, only for the checks in flake.nix. Nothing here is ever started.
{ self, nixpkgs, pkgs }:
rec {
  # The configuration of a system with this airlock.yaml and more modules
  config = airlockExample: extra: (nixpkgs.lib.nixosSystem {
    system = "x86_64-linux";
    modules = [ self.nixosModules.default extra {
      boot.loader.grub.enable = false;
      fileSystems."/" = { device = "none"; fsType = "tmpfs"; };
      system.stateVersion = "26.05";
      services.warden = {
        enable = true; domain = "warden.example.com"; harmlessFile = pkgs.emptyFile;
        upstream = { network = "upstream"; address = "mcp:8080"; };
        files = { airlockEnv = "/run/a.env"; appEnv = "/run/w.env"; };
        render = {
          enable = true;
          settings = builtins.fromJSON (builtins.readFile ./render-example.json);
          airlock = builtins.fromJSON (builtins.readFile airlockExample);
          files = { hashes = "/run/h.json"; secret = "/run/s"; };
        };
      };
    } ];
  }).config;

  failed = cfg: map (a: a.message) (builtins.filter (a: !a.assertion) cfg.assertions);

  # The assertions must hold and the unit of render must build.
  renderUnit = airlockExample: extra:
    let cfg = config airlockExample extra;
    in if failed cfg == [ ] then cfg.systemd.units."warden-render.service".unit else throw (toString (failed cfg));

  login = {
    services.warden.login = {
      enable = true;
      publicKey = { kty = "OKP"; crv = "X25519"; x = "example"; };
      serverAddresses = [ "203.0.113.7" ];
      agentBrowsers.agent-a = "10.87.16.10";
      files = { storeToken = "/run/st"; vaultKey = "/run/vk"; loginToken = "/run/lt"; serviceToken = "/run/svt"; privateKey = "/run/pk"; };
    };
  };
}
