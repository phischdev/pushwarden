# Bitwarden des Betreibers als Quelle für secret-store, über die offizielle CLI (realm/login-store-bitwarden.yaml).
#
# Einrichtung einmal im Terminal: sudo warden-bitwarden-setup. Dabei entsteht der Session-Schlüssel der CLI. Er öffnet den
# Vault, der daneben verschlüsselt liegt, gilt ohne Ablauf und wird so aufbewahrt:
#   Platte:  ${cred}, verschlüsselt mit dem Schlüssel dieses Servers (systemd-creds, /var/lib/systemd/credential.secret)
#   Betrieb: ${sessionDir}, nur im Arbeitsspeicher, beim Start ausgepackt
# Grenze: root auf diesem Server kann den ganzen Vault lesen. Bewusst so in Kauf genommen.
#
# NICHT ins Backup: ${storeDir} (darin der API-Key im Klartext), ${cred} und credential.secret.
# Nach neuem Master-Passwort meldet Bitwarden die CLI ab; dann antwortet secret-store store_needs_setup: neu einrichten.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.warden.login;
  storeDir = "/var/lib/realms/warden/secret-store";
  dataDir = "${storeDir}/bitwarden";
  cred = "/var/lib/realms/warden/bitwarden-session.cred";
  sessionDir = "/run/warden-login/session";
  image = import ./login-image.nix { inherit pkgs; bitwarden = true; };
  # Mit "config server" spricht die CLI nur diesen einen Namen an (/api, /identity, /events)
  host = lib.removePrefix "https://" cfg.bitwarden.server;

  composeFile = pkgs.writeText "warden-login-bitwarden.yaml" (builtins.replaceStrings
    [ "@sessionDir@" "@serverAddresses@" "@bitwardenHosts@" ]
    [ sessionDir (lib.concatStringsSep "," cfg.serverAddresses) host ]
    (builtins.readFile ../realm/login-store-bitwarden.yaml));

  setup = pkgs.writeShellApplication {
    name = "warden-bitwarden-setup";
    runtimeInputs = [ pkgs.docker config.systemd.package pkgs.coreutils ];
    text = ''
      PROJECT=warden SERVER=${cfg.bitwarden.server} RUN_DIR=/run/warden-login DATA_DIR=${dataDir} CRED=${cred} EXTRA=()
    '' + builtins.readFile ./bitwarden-setup.sh;
  };
  disconnect = pkgs.writeShellApplication {
    name = "warden-bitwarden-disconnect";
    runtimeInputs = [ pkgs.docker pkgs.coreutils ];
    text = ''
      [ "$(id -u)" = 0 ] || { echo "Bitte mit sudo starten."; exit 1; }
      docker stop warden-secret-store-1 >/dev/null
      rm -f ${dataDir}/data.json* ${cred}* ${sessionDir}/key
      docker start warden-secret-store-1 >/dev/null
      echo "Getrennt. Jetzt noch im Web-Tresor den API-Key erneuern, dann ist auch der alte wertlos."
    '';
  };
in
{
  options.services.warden.login.bitwarden = {
    enable = lib.mkEnableOption "Bitwarden als Quelle der Einträge";
    server = lib.mkOption {
      type = lib.types.enum [ "https://vault.bitwarden.com" "https://vault.bitwarden.eu" ];
      description = "Region des Kontos.";
    };
  };

  config = lib.mkIf (cfg.enable && cfg.bitwarden.enable) {
    services.warden.extraCompose = lib.mkAfter [ composeFile ];
    services.warden.extraImages = [ image ];
    environment.systemPackages = [ setup disconnect ];
    systemd.tmpfiles.rules = [
      "d ${dataDir} 0700 10016 10016 -"
      "d /run/warden-login 0711 root root -"
      "d ${sessionDir} 0700 10016 10016 -"
    ];
    # Vor den Containern; ohne Einrichtung bleibt der Ordner leer und secret-store meldet store_needs_setup
    systemd.services.realm-warden.preStart = ''
      if [ -e ${cred} ]; then
        set -o pipefail
        ${config.systemd.package}/bin/systemd-creds decrypt --name=bitwarden-session ${cred} - \
          | install -m 0400 -o 10016 -g 10016 /dev/stdin ${sessionDir}/key \
          || echo "Bitwarden-Schlüssel nicht lesbar, bitte warden-bitwarden-setup neu ausführen"
      fi
    '';
  };
}
