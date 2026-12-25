# secret-store, browser-login, Egress-Proxy und Browser-Relais in einem Image: Node und der Ordner login/, keine Shell.
# Node führt TypeScript direkt aus, es gibt keinen Build. Welcher Teil läuft, steht als command in realm/login.yaml.
# Mit bitwarden = true zusätzlich Bitwardens offizielle CLI, nur für secret-store.
{ pkgs, bitwarden ? false }:
let
  inherit (pkgs) lib;
  nodejs = pkgs.nodejs-slim_22;
  app = pkgs.buildNpmPackage {
    pname = "warden-login";
    version = "0.1.0";
    src = lib.fileset.toSource { root = ../login; fileset = lib.fileset.unions [ ../login/package.json ../login/package-lock.json ../login/src ]; };
    # Ändert sich package-lock.json: auf lib.fakeHash setzen, bauen, "got" eintragen.
    npmDepsHash = "sha256-oHJop9BUQY4msEUcok89wwv32Vcg/myFEuVljIWozag=";
    nodejs = pkgs.nodejs_22;
    # Kein Paket führt beim Installieren eigenen Code aus.
    npmFlags = [ "--ignore-scripts" "--omit=dev" ];
    npmRebuildFlags = [ "--ignore-scripts" ];
    dontNpmBuild = true;
    installPhase = "mkdir $out; cp -r src node_modules package.json $out/";
    dontFixup = true;
  };
in
assert lib.assertMsg (lib.versionAtLeast nodejs.version "22.18") "warden-login braucht Node ab 22.18 (TypeScript ohne Build).";
pkgs.dockerTools.buildLayeredImage {
  name = "local/warden-login${lib.optionalString bitwarden "-bitwarden"}";
  tag = "nix";
  config = {
    Entrypoint = [ (lib.getExe nodejs) "--disable-warning=ExperimentalWarning" ];
    WorkingDir = "${app}";
    User = "10017:10017";
    Env = [ "NODE_ENV=production" "SSL_CERT_FILE=${pkgs.cacert}/etc/ssl/certs/ca-bundle.crt" ]
      ++ lib.optional bitwarden "BW_BIN=${lib.getExe pkgs.bitwarden-cli}";
  };
}
