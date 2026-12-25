# Logins für Agenten: secret-store und browser-login hinter Airlock (Code und README in login/). Standardmäßig aus.
# Aufbau: realm/login.yaml. Airlocks Regeln dafür schreibt der Aufrufer in seine airlock.yaml, siehe login/README.md.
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
    enable = lib.mkEnableOption "Logins für Agenten (secret-store und browser-login)";
    agentBrowsers = lib.mkOption {
      type = lib.types.attrsOf (lib.types.strMatching "[0-9]+\\.[0-9]+\\.[0-9]+\\.[0-9]+");
      default = { };
      example = { agent-a = "10.87.16.10"; };
      description = ''
        Name des Agenten in Airlock und Adresse seines Browsers. Je Agent entsteht ein eigenes internes Netz
        warden-login-<agent> (/24 um die Adresse); dort antwortet agent-relay auf Port 9223. Ein gemeinsames Netz hieße,
        dass ein Agent den Browser des anderen steuern und dessen Sitzung übernehmen kann.
      '';
    };
    serverAddresses = lib.mkOption {
      type = lib.types.listOf lib.types.str;
      example = [ "203.0.113.7" ];
      description = "Öffentliche Adressen dieses Servers. Das Login-Chromium darf sie nicht ansteuern; aus Docker heraus führten sie auf den Server selbst.";
    };
    publicKey = lib.mkOption { type = lib.types.attrsOf lib.types.str; description = "Öffentlicher Schlüssel von browser-login (JWK, X25519), aus login/src/shared/new-keys.ts."; };
    files.storeToken = path "Token, mit dem Airlock secret-store aufruft; lesbar für UID 10016.";
    files.vaultKey = path "Nur ohne Bitwarden: Schlüssel der Tresor-Datei, 32 Byte base64; lesbar für UID 10016.";
    files.loginToken = path "Token, mit dem Airlock browser-login aufruft; lesbar für UID 10017.";
    files.serviceToken = path "Token des Airlock-Agenten browser-login; lesbar für UID 10017.";
    files.privateKey = path "Privater Schlüssel von browser-login (JWK); lesbar für UID 10017.";
  };

  config = lib.mkIf cfg.enable (lib.mkMerge [ (import ./login-firewall.nix) {
    services.warden.extraCompose = [ composeFile ] ++ lib.optional (!cfg.bitwarden.enable) fileStore;
    services.warden.extraImages = [ image browserImage ];
    systemd.tmpfiles.rules = [ "d ${storeDir} 0700 10016 10016 -" ];
    assertions = [
      {
        assertion = lib.allUnique (map subnet (lib.attrValues cfg.agentBrowsers));
        message = "services.warden.login.agentBrowsers: Jeder Agent braucht ein eigenes /24.";
      }
      {
        assertion = lib.all (n: builtins.match "[a-z0-9][a-z0-9-]*" n != null) agents;
        message = "services.warden.login.agentBrowsers: Namen nur aus a-z, 0-9 und Bindestrich.";
      }
      {
        assertion = !(cfg.publicKey ? d);
        message = "services.warden.login.publicKey enthält den privaten Schlüssel (Feld d). Er stünde damit lesbar im Nix-Store.";
      }
      {
        assertion = lib.all (u: lib.hasInfix u (if config.services.warden.render.enable then builtins.toJSON config.services.warden.render.settings else config.services.warden.renderedConfig)) [ "http://secret-store:8080/mcp" "http://browser-login:8080/mcp" ];
        message = "services.warden.login: airlock.yaml kennt secret-store oder browser-login nicht, siehe login/README.md.";
      }
      {
        assertion = lib.all (p: lib.elem p airlock.patches) [ "forward-cancel" "approval-receipt" ];
        message = "services.warden.login braucht die Airlock-Patches forward-cancel (sonst bleiben Anfragen stehen, auf die niemand mehr wartet) und approval-receipt (ohne Beleg öffnet der secret-store nichts).";
      }
    ];
  } ]);
}
