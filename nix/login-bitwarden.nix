# The operator's Bitwarden as the source for secret-store, through the official CLI (realm/login-store-bitwarden.yaml).
#
# Set up once in a terminal: sudo warden-bitwarden-setup. That creates the CLI's session key. It opens the vault that lies
# next to it encrypted, never expires and is kept like this:
#   on disk:     ${cred}, encrypted with this server's key (systemd-creds, /var/lib/systemd/credential.secret)
#   in use:      ${sessionDir}, in memory only, unpacked at start
# Limit: root on this server can read the whole vault. Accepted on purpose.
#
# NOT into the backup: ${storeDir} (holds the API key in plain text), ${cred} and credential.secret.
# After a new master password, Bitwarden signs the CLI out; secret-store then answers store_needs_setup: set it up again.
{ config, lib, pkgs, ... }:
let
  cfg = config.services.warden.login;
  storeDir = "/var/lib/realms/warden/secret-store";
  dataDir = "${storeDir}/bitwarden";
  cred = "/var/lib/realms/warden/bitwarden-session.cred";
  sessionDir = "/run/warden-login/session";
  image = import ./login-image.nix { inherit pkgs; bitwarden = true; };
  # With "config server" the CLI talks to this one name only (/api, /identity, /events)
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
      [ "$(id -u)" = 0 ] || { echo "Please run this with sudo."; exit 1; }
      docker stop warden-secret-store-1 >/dev/null
      rm -f ${dataDir}/data.json* ${cred}* ${sessionDir}/key
      docker start warden-secret-store-1 >/dev/null
      echo "Disconnected. Now renew the API key in the web vault, then the old one is worthless too."
    '';
  };
in
{
  options.services.warden.login.bitwarden = {
    enable = lib.mkEnableOption "Bitwarden as the source of the entries";
    server = lib.mkOption {
      type = lib.types.enum [ "https://vault.bitwarden.com" "https://vault.bitwarden.eu" ];
      description = "Region of the account.";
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
    # Before the containers; without a setup the folder stays empty and secret-store answers store_needs_setup
    systemd.services.realm-warden.preStart = ''
      if [ -e ${cred} ]; then
        set -o pipefail
        ${config.systemd.package}/bin/systemd-creds decrypt --name=bitwarden-session ${cred} - \
          | install -m 0400 -o 10016 -g 10016 /dev/stdin ${sessionDir}/key \
          || echo "Cannot read the Bitwarden key, please run warden-bitwarden-setup again"
      fi
    '';
  };
}
