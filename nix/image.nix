# Warden (Freigabe-App) als Docker-Image, gebaut mit Nix aus diesem Repo.
# Ein einzelnes statisches Programm, keine Shell. Läuft als UID 10011; der Ausgang (compose.yaml) nutzt dasselbe Image.
{ pkgs, quelle }:
let
  warden = import ./package.nix { inherit pkgs quelle; };
in
pkgs.dockerTools.buildLayeredImage {
  name = "local/warden";
  # Fester Tag wie bei cliproxyapi-image.nix: compose.yaml muss bei Updates nicht mitgezogen werden.
  tag = "nix";
  contents = [ pkgs.cacert ];
  extraCommands = "mkdir -m 1777 tmp; mkdir -p data";
  config = {
    Entrypoint = [ (pkgs.lib.getExe warden) ];
    User = "10011:10011";
    Env = [ "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" ];
    Labels."org.opencontainers.image.revision" = quelle.rev or "dirty";
  };
}
