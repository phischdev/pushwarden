# airlock.yaml from Airlock's own configuration and warden.yaml, written only by "warden render" (one writer for Compose,
# app and this module). warden.yaml comes from services.warden.render.settings, sits in the store and is copied to ${dir}.
#
# Airlock mounts airlock.yaml read-only (compose.yaml) and reloads it by itself when it changes: a changed warden.yaml
# restarts only this unit, not Airlock. render runs as UID 10010 (Airlock), so the file belongs to its reader from the
# start, also at the moment of the atomic rename.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.warden;
  r = cfg.render;
  dir = "/var/lib/realms/warden/config";
  warden = import ./package.nix { inherit pkgs; repo = self; };
  airlock = import ./airlock.nix { inherit pkgs; };
  # JSON is valid YAML; render reads it as such.
  wardenYaml = (pkgs.formats.json { }).generate "warden.yaml" r.settings;
  providersYaml = (pkgs.formats.json { }).generate "providers.yaml" r.airlock;
in
{
  options.services.warden.render = {
    enable = lib.mkEnableOption "airlock.yaml from warden render instead of services.warden.airlockConfig";
    settings = lib.mkOption {
      type = (pkgs.formats.json { }).type;
      description = "Content of warden.yaml (domain, https, approval_timeout), see docs/configuration.md.";
    };
    airlock = lib.mkOption {
      type = (pkgs.formats.json { }).type;
      description = "Airlock's own configuration: providers, tool_groups, agents. render passes it on and adds Warden's part.";
    };
    files.hashes = lib.mkOption {
      type = lib.types.str;
      description = "JSON { client = SHA-256 of its token }, readable for UID 10010. A client without an entry cannot sign in.";
    };
    files.secret = lib.mkOption {
      type = lib.types.str;
      description = "Management secret of Airlock and the app, readable for UID 10010. If the file is missing, render creates it.";
    };
  };

  config = lib.mkIf (cfg.enable && r.enable) {
    services.warden.files.airlockConfig = "${dir}/airlock.yaml";

    # Without a valid configuration there is no new system: render with placeholders, then Airlock's own check.
    system.checks = [ (airlock.renderCheck { inherit warden wardenYaml providersYaml; }) ];

    systemd.tmpfiles.rules = [ "d ${dir} 0750 10010 10010 -" ];

    systemd.services.warden-render = {
      description = "airlock.yaml from warden.yaml (warden render)";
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
