# Warden (the approval app) as a Docker image, built with Nix from this repository.
# One static program, no shell. Runs as UID 10011; the proxy "ausgang" in realm/compose.yaml uses the same image.
{ pkgs, repo }:
let
  warden = import ./package.nix { inherit pkgs repo; };
in
pkgs.dockerTools.buildLayeredImage {
  name = "local/warden";
  # A fixed tag is safe here: realm-warden loads the image at every start, and Compose recreates the container when its ID changed.
  tag = "nix";
  contents = [ pkgs.cacert ];
  extraCommands = "mkdir -m 1777 tmp; mkdir -p data";
  config = {
    Entrypoint = [ (pkgs.lib.getExe warden) ];
    User = "10011:10011";
    Env = [ "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" ];
    Labels."org.opencontainers.image.revision" = repo.rev or "dirty";
  };
}
