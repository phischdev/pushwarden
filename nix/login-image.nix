# secret-store, browser-login, egress proxy and browser relay in one image: Node and the folder login/, no shell.
# Node runs TypeScript directly, there is no build. Which part runs is the command in realm/login.yaml.
# With bitwarden = true also Bitwarden's official CLI, for secret-store only.
{ pkgs, bitwarden ? false }:
let
  inherit (pkgs) lib;
  nodejs = pkgs.nodejs-slim_22;
  app = pkgs.buildNpmPackage {
    pname = "warden-login";
    version = "0.1.0";
    src = lib.fileset.toSource { root = ../login; fileset = lib.fileset.unions [ ../login/package.json ../login/package-lock.json ../login/src ]; };
    # When package-lock.json changes: set to lib.fakeHash, build, enter the value after "got".
    npmDepsHash = "sha256-oHJop9BUQY4msEUcok89wwv32Vcg/myFEuVljIWozag=";
    nodejs = pkgs.nodejs_22;
    # No package runs its own code while installing.
    npmFlags = [ "--ignore-scripts" "--omit=dev" ];
    npmRebuildFlags = [ "--ignore-scripts" ];
    dontNpmBuild = true;
    installPhase = "mkdir $out; cp -r src node_modules package.json $out/";
    dontFixup = true;
  };
in
assert lib.assertMsg (lib.versionAtLeast nodejs.version "22.18") "warden-login needs Node 22.18 or later (TypeScript without a build).";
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
