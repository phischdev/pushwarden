# airlock.yaml aus Airlocks eigener Konfiguration und warden.yaml, geschrieben allein von "warden render" (ein Schreiber
# für Compose, App und dieses Modul). warden.yaml entsteht aus services.warden.render.settings im Store und wird nach
# ${dir} kopiert.
#
# Airlock bindet airlock.yaml nur lesend ein (compose.yaml) und lädt sie bei Änderung selbst neu: Eine geänderte
# warden.yaml startet nur diese Unit neu, nicht Airlock. render läuft als UID 10010 (Airlock), so gehört die Datei
# von Anfang an dem Leser, auch im Moment des atomaren Umbenennens.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.warden;
  r = cfg.render;
  dir = "/var/lib/realms/warden/config";
  warden = import ./package.nix { inherit pkgs; quelle = self; };
  airlock = import ./airlock.nix { inherit pkgs; };
  # JSON ist gültiges YAML; render liest es so.
  wardenYaml = (pkgs.formats.json { }).generate "warden.yaml" r.settings;
  providersYaml = (pkgs.formats.json { }).generate "providers.yaml" r.airlock;
in
{
  options.services.warden.render = {
    enable = lib.mkEnableOption "airlock.yaml von warden render statt services.warden.airlockConfig";
    settings = lib.mkOption {
      type = (pkgs.formats.json { }).type;
      description = "Inhalt von warden.yaml (domain, https, approval_timeout), siehe README des Repos.";
    };
    airlock = lib.mkOption {
      type = (pkgs.formats.json { }).type;
      description = "Airlocks eigene Konfiguration: providers, tool_groups, agents. render reicht sie durch und legt Wardens Teil dazu.";
    };
    files.hashes = lib.mkOption {
      type = lib.types.str;
      description = "JSON { client = SHA-256 seines Tokens }, lesbar für UID 10010. Ein Client ohne Eintrag kann sich nicht anmelden.";
    };
    files.secret = lib.mkOption {
      type = lib.types.str;
      description = "Management-Geheimnis von Airlock und App, lesbar für UID 10010. Fehlt die Datei, legt render sie an.";
    };
  };

  config = lib.mkIf (cfg.enable && r.enable) {
    services.warden.files.airlockConfig = "${dir}/airlock.yaml";

    # Ohne gültige Konfiguration kein neues System: render mit Platzhaltern, dann Airlocks eigene Prüfung.
    system.checks = [ (airlock.renderCheck { inherit warden wardenYaml providersYaml; }) ];

    systemd.tmpfiles.rules = [ "d ${dir} 0750 10010 10010 -" ];

    systemd.services.warden-render = {
      description = "airlock.yaml aus warden.yaml (warden render)";
      wantedBy = [ "realm-warden.service" ];
      before = [ "realm-warden.service" ];
      restartTriggers = [ wardenYaml providersYaml ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        User = "10010";
        Group = "10010";
        UMask = "0077";
      };
      script = ''
        install -m 0444 ${wardenYaml} ${dir}/warden.yaml
        ${lib.getExe warden} render -input ${dir}/warden.yaml -airlock ${providersYaml} -hashes ${r.files.hashes} -secret ${r.files.secret} -session-key ${dir}/session-id-key -output ${dir}/airlock.yaml
      '';
    };
    systemd.services.realm-warden = {
      requires = [ "warden-render.service" ];
      after = [ "warden-render.service" ];
    };
  };
}
