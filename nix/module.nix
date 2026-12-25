# NixOS-Modul für den ganzen Warden: Airlock, Freigabe-App, Netze, Relais, Probe-Server. Aufbau: realm/compose.yaml.
#
# Absichtlich klein: Airlock wird mit seiner eigenen Konfigurationsdatei eingestellt, samt Diensten und Ebenen
# (tool_groups) und Agenten; Warden übersetzt daran nichts. Geheimnisse legt der Aufrufer ab (z. B. sops-nix); das Modul kennt nur Pfade.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.warden;
  stateDir = "/var/lib/realms/warden";
  image = import ./image.nix { inherit pkgs; quelle = self; };
  relayImage = import ./relay-image.nix { inherit pkgs; };
  airlock = import ./airlock.nix { inherit pkgs; };

  # Als echte Datei (mode): Docker folgt im Build-Ordner keinem Verweis in den Nix-Store.
  buildFiles = [ "airlock/Dockerfile" ] ++ map (n: "airlock/${n}.patch") airlock.patches
    ++ [ "probe/Dockerfile" "probe/package.json" "probe/package-lock.json" "probe/server.mjs" ];
  source = name: ../realm + "/${name}";

  composeFile = pkgs.writeText "warden-compose.yaml" (builtins.replaceStrings
    [ "@domain@" "@airlockEnv@" "@appEnv@" "@airlockConfig@" "@network@" "@upstream@" "@agentAliases@" ]
    [ cfg.domain cfg.files.airlockEnv cfg.files.appEnv cfg.files.airlockConfig cfg.upstream.network cfg.upstream.address
      (builtins.toJSON cfg.upstream.agentRelayAliases) ]
    (builtins.readFile ../realm/compose.yaml));
  compose = "docker compose -p warden -f /etc/realms/warden/compose.yaml" + lib.concatMapStrings (f: " -f ${f}") cfg.extraCompose;
  path = description: lib.mkOption { type = lib.types.str; inherit description; };
in
{
  imports = [ ./login.nix (import ./render.nix self) ];

  options.services.warden = {
    enable = lib.mkEnableOption "Warden (Airlock und Freigabe-App)";
    domain = lib.mkOption {
      type = lib.types.str;
      description = "Name der Freigabe-App. Passkeys, Pushes und die App auf dem Home-Bildschirm hängen daran: nie ändern.";
    };
    airlockConfig = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Airlocks eigene airlock.yaml, mit tool_groups und agents. Entfällt mit render.enable.";
    };
    harmlessFile = lib.mkOption { type = lib.types.path; description = "Werkzeuge, die Warden als harmlos anzeigt, je Zeile eins."; };
    upstream.network = path "Docker-Netz mit dem MCP-Server und den Agenten in Containern.";
    upstream.address = path "MCP-Server dahinter, Name:Port in diesem Netz.";
    upstream.agentRelayAliases = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[a-z0-9][a-z0-9.-]*");
      default = [ ];
      example = [ "gateway" ];
      description = "Weitere Namen, unter denen Agenten im Netz upstream Airlock erreichen (Durchreiche agents-relay). Für Agenten, deren Konfiguration schon einen anderen Namen nennt.";
    };
    files.airlockConfig = path "Fertige airlock.yaml zur Laufzeit (Inhalt: renderedConfig, Hashes eingesetzt), lesbar für UID 10010.";
    files.airlockEnv = path "MANAGEMENT_API_SECRET, WARDEN_HOOK_TOKEN und was airlock.yaml sonst braucht.";
    files.appEnv = path "WARDEN_AIRLOCK_SECRET, WARDEN_HOOK_TOKEN.";
    extraCompose = lib.mkOption { type = lib.types.listOf lib.types.path; default = [ ]; internal = true; description = "Weitere Compose-Dateien, von Teilen wie nix/login.nix."; };
    extraImages = lib.mkOption { type = lib.types.listOf lib.types.path; default = [ ]; internal = true; description = "Images dazu."; };
    renderedConfig = lib.mkOption {
      type = lib.types.str; readOnly = true;
      description = "airlock.yaml, wie sie ist; darin ersetzt der Aufrufer nur noch die Hashes.";
    };
  };

  config = lib.mkIf cfg.enable {
    services.warden.renderedConfig = if cfg.render.enable then "" else builtins.readFile cfg.airlockConfig;

    assertions = [{
      assertion = cfg.render.enable || cfg.airlockConfig != null;
      message = "services.warden: airlockConfig setzen oder render.enable.";
    } {
      assertion = cfg.render.enable || lib.hasInfix "session_id_key:" cfg.renderedConfig;
      message = "services.warden: airlock.yaml braucht server.session_id_key (eigener Zufallswert, z. B. \"\${SESSION_ID_KEY}\" aus files.airlockEnv). Sonst überstehen Regeln für eine Session keinen Neustart.";
    } {
      assertion = lib.hasInfix "image: warden-airlock:${builtins.substring 0 7 airlock.rev}-" (builtins.readFile ../realm/compose.yaml);
      message = "services.warden: Image-Tag in realm/compose.yaml passt nicht zum Airlock-Commit im Dockerfile.";
    }];
    # Ohne gültige Airlock-Konfiguration kein neues System.
    system.checks = lib.optional (!cfg.render.enable) (airlock.configCheck cfg.renderedConfig);

    environment.etc = lib.listToAttrs (map
      (name: lib.nameValuePair "realms/warden/${name}" { source = source name; mode = "0444"; }) buildFiles) // {
      "realms/warden/harmlos" = { source = cfg.harmlessFile; mode = "0444"; };
      "realms/warden/compose.yaml".source = composeFile;
      # Abnahme: sudo bash /etc/realms/warden/test-airlock.sh
      "realms/warden/test-airlock.sh".source = ../realm/test-airlock.sh;
      # Harmlose Test-Anfrage aufs Handy: sudo bash /etc/realms/warden/anfrage.sh
      "realms/warden/anfrage.sh".source = ../realm/anfrage.sh;
    };

    # Nutzer ohne Konto auf dem Host, gleich in compose.yaml, Dockerfile und image.nix.
    systemd.tmpfiles.rules = [
      "d ${stateDir} 0755 root root -"
      # Protokoll mit den Argumenten der Aufrufe
      "d ${stateDir}/airlock 0700 10010 10010 -"
      # Passkeys, Sitzungen, Push-Anmeldungen und der Push-Schlüssel
      "d ${stateDir}/warden 0700 10011 10011 -"
    ];

    systemd.services.realm-warden = {
      description = "Warden-Realm (Airlock und Freigabe-App)";
      wantedBy = [ "multi-user.target" ];
      after = [ "docker.service" "network-online.target" ];
      requires = [ "docker.service" ];
      wants = [ "network-online.target" ];
      restartTriggers = [ image relayImage composeFile cfg.harmlessFile cfg.renderedConfig ] ++ cfg.extraCompose ++ cfg.extraImages ++ map source buildFiles;
      path = [ pkgs.docker ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        # Beim ersten Mal baut Docker Airlock samt better-sqlite3 aus dem Quelltext (mehrere Minuten).
        TimeoutStartSec = "20min";
      };
      # --wait: der Dienst gilt erst als gestartet, wenn Airlock gesund ist. Sonst bliebe eine abgelehnte Konfiguration
      # (Container startet endlos neu) unbemerkt.
      script = ''
        docker load -q -i ${image}
        docker load -q -i ${relayImage}
        ${lib.concatMapStringsSep "\n" (i: "docker load -q -i ${i}") cfg.extraImages}
        # Ohne --build: gebaut wird nur, wenn das Image fehlt (der Airlock-Bau braucht kurz 3 GB Platte). Nach einer
        # Änderung an airlock/ oder probe/ deshalb das Tag in compose.yaml erhöhen.
        ${compose} up -d --remove-orphans --wait --wait-timeout 180
      '';
      preStop = "${compose} down";
    };
  };
}
