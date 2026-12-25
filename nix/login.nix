# Logins for agents: secret-store and browser-login behind Airlock (code and README in login/). Off by default.
# Layout: realm/login.yaml. The caller writes Airlock's rules for it into airlock.yaml, see login/README.md.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.warden.login;
  image = import ./login-image.nix { inherit pkgs; };
  browserImage = import ./login-browser-image.nix { inherit pkgs; };
  airlock = import ./airlock.nix { inherit pkgs; };
  storeDir = "/var/lib/realms/warden/secret-store";
  json = name: value: pkgs.writeText name (builtins.toJSON value);
  agents = lib.attrNames cfg.agentBrowsers;
  subnet = address: lib.concatStringsSep "." (lib.take 3 (lib.splitString "." address)) + ".0/24";

  composeFile = pkgs.writeText "warden-login.yaml" (builtins.replaceStrings
    [ "@storeDir@" "@storeToken@" "@recipients@" "@loginToken@" "@serviceToken@" "@privateKey@" "@agentBrowsers@"
      "@seccomp@" "@node@" "@serverAddresses@" "@agentNetworks@" "@agentNetworkDefinitions@" ]
    [ storeDir cfg.files.storeToken "${json "recipients.json" { browser-login = cfg.publicKey; }}"
      cfg.files.loginToken cfg.files.serviceToken cfg.files.privateKey "${json "agent-browsers.json" (lib.mapAttrs (_: a: "http://${a}:9223") cfg.agentBrowsers)}"
      "${import ./login-browser-seccomp.nix { inherit pkgs; }}" (lib.getExe pkgs.nodejs-slim_22)
      (lib.concatStringsSep "," cfg.serverAddresses)
      (lib.concatMapStrings (n: ", agent-${n}: {}") agents)
      (lib.concatMapStringsSep "\n" (n: "  agent-${n}: { internal: true, name: warden-login-${n}, driver_opts: { com.docker.network.bridge.name: wlogin-${builtins.substring 0 8 (builtins.hashString "sha256" n)} }, ipam: { config: [{ subnet: ${subnet cfg.agentBrowsers.${n}} }] } }") agents) ]
    (builtins.readFile ../realm/login.yaml));
  fileStore = pkgs.writeText "warden-login-file.yaml" (builtins.replaceStrings [ "@vaultKey@" ] [ cfg.files.vaultKey ] (builtins.readFile ../realm/login-store-file.yaml));
  path = description: lib.mkOption { type = lib.types.str; inherit description; };
in
{
  imports = [ ./login-bitwarden.nix ];

  options.services.warden.login = {
    enable = lib.mkEnableOption "logins for agents (secret-store and browser-login)";
    agentBrowsers = lib.mkOption {
      type = lib.types.attrsOf (lib.types.strMatching "[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+");
      default = { };
      example = { agent-a = "10.87.16.10"; };
      description = ''
        Name of the agent in Airlock and address of its browser. Every agent gets an internal network of its own,
        warden-login-<agent> (the /24 around the address); agent-relay answers there on port 9223. With a shared network,
        one agent could control another's browser and take over its session.
      '';
    };
    serverAddresses = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      example = [ "203.0.113.7" ];
      description = "Public addresses of this server. The login Chromium may not open them; from inside Docker they would lead to the server itself.";
    };
    publicKey = lib.mkOption { type = lib.types.attrsOf lib.types.str; description = "Public key of browser-login (JWK, X25519), from login/src/shared/new-keys.ts."; };
    files.storeToken = path "Token with which Airlock calls secret-store; readable for UID 10016.";
    files.vaultKey = path "Only without Bitwarden: key of the vault file, 32 bytes in base64; readable for UID 10016.";
    files.loginToken = path "Token with which Airlock calls browser-login; readable for UID 10017.";
    files.serviceToken = path "Token of the Airlock agent browser-login; readable for UID 10017.";
    files.privateKey = path "Private key of browser-login (JWK); readable for UID 10017.";
  };

  config = lib.mkIf cfg.enable (lib.mkMerge [ (import ./login-firewall.nix { inherit config; }) {
    services.warden.extraCompose = [ composeFile ] ++ lib.optional (!cfg.bitwarden.enable) fileStore;
    services.warden.extraImages = [ image browserImage ];
    systemd.tmpfiles.rules = [ "d ${storeDir} 0700 10016 10016 -" ];
    assertions = [
      {
        assertion = lib.allUnique (map subnet (lib.attrValues cfg.agentBrowsers));
        message = "services.warden.login.agentBrowsers: every agent needs a /24 of its own.";
      }
      {
        assertion = lib.all (n: builtins.match "[a-z0-9][a-z0-9-]*" n != null) agents;
        message = "services.warden.login.agentBrowsers: names may contain only a-z, 0-9 and hyphens.";
      }
      {
        assertion = !(cfg.publicKey ? d);
        message = "services.warden.login.publicKey contains the private key (field d). Everyone could read it in the Nix store.";
      }
      {
        assertion = lib.all (u: lib.hasInfix u (if config.services.warden.render.enable then builtins.toJSON config.services.warden.render.airlock else config.services.warden.renderedConfig)) [ "http://secret-store:8080/mcp" "http://browser-login:8080/mcp" ];
        message = "services.warden.login: airlock.yaml does not know secret-store or browser-login, see login/README.md.";
      }
      {
        assertion = lib.all (p: lib.elem p airlock.patches) [ "forward-cancel" "approval-receipt" ];
        message = "services.warden.login needs the Airlock patches forward-cancel (otherwise requests stay open that nobody waits for) and approval-receipt (without a receipt, secret-store opens nothing).";
      }
    ];
  } ]);
}
