# Our fork of Airlock, built with Nix. Not what runs in the realm (Docker builds that, realm/airlock/Dockerfile).
# It only answers: do its tests pass, and does exactly this version accept the configuration?
# The commit stands in the Dockerfile alone, so both builds stay the same.
{ pkgs }:
let
  inherit (pkgs) lib;
  dockerfile = builtins.readFile ../realm/airlock/Dockerfile;
  rev = lib.head (lib.splitString " " (lib.elemAt (lib.splitString "airlock.git#" dockerfile) 1));

  # Airlock's main, where our branches start. Only to tell which tests are ours.
  upstream = pkgs.fetchFromGitHub {
    owner = "airlock-dev"; repo = "airlock"; rev = "65b2639af8fa5bb0017c264814f63d0b410a0540";
    hash = "sha256-MoiT1/RtRwfEVoeMx8anIFd9SO10lVuuQhP61SQ+mqw=";
  };
  nodejs = pkgs.nodejs_22;

  airlock = pkgs.buildNpmPackage {
    pname = "airlock-warden";
    version = builtins.substring 0 7 rev;
    src = pkgs.fetchFromGitHub { owner = "phischdev"; repo = "airlock"; inherit rev; hash = "sha256-93BFrkW3QCRzajtgLqtLTx95d0SPUnhGNeQjAswkOH0="; };
    npmDepsHash = "sha256-g4+vPPuDGqkfrtgMyBe3MilxWr/7xql7zlYXQoeqzd0=";
    inherit nodejs;
    # As in the Dockerfile: no package runs its own code while installing.
    npmFlags = [ "--ignore-scripts" ];
    npmRebuildFlags = [ "--ignore-scripts" ];
    buildPhase = "runHook preBuild; npx --no-install tsc; runHook postBuild";
    installPhase = "mkdir $out; cp -r dist node_modules package.json $out/";
    dontFixup = true;
  };

  # Airlock's own check and our lock (login-lock.mjs) on ./airlock.yaml. Every ${NAME} in it gets a placeholder.
  checkConfig = ''
    for v in $(grep -v '^ *#' airlock.yaml | grep -oE '\$\{[A-Z0-9_]+\}' | tr -d '${"$"}{}' | sort -u); do
      export "$v=placeholder-placeholder-placeholder-placeholder"
    done
    HOME=$PWD ${lib.getExe nodejs} ${airlock}/dist/index.js config check --strict --config airlock.yaml | tee $out
    ${lib.getExe pkgs.yq-go} -o=json airlock.yaml > airlock.json; ${lib.getExe nodejs} ${./login-lock.mjs} airlock.json
  '';
in
{
  inherit airlock rev;

  # renderCheck: warden render with a placeholder secret and without tokens, then checkConfig.
  renderCheck = { warden, wardenYaml, providersYaml }: pkgs.runCommand "warden-render-check" { } ''
    mkdir in; cp ${wardenYaml} in/warden.yaml
    echo placeholder-placeholder-placeholder-placeholder > secret
    ${lib.getExe warden} render -input in/warden.yaml -airlock ${providersYaml} -hashes none.json -secret secret -output airlock.yaml
    ${checkConfig}'';

  # configCheck TEXT: checks a finished airlock.yaml while the system is built. If it fails after an Airlock update,
  # there is no new system at all.
  configCheck = text: pkgs.runCommand "airlock-config-check" { inherit text; passAsFile = [ "text" ]; } ''
    sed -E 's/token_sha256: "[^"]*"/token_sha256: "${lib.concatStrings (lib.genList (_: "0") 64)}"/' "$textPath" > airlock.yaml
    ${checkConfig}'';

  # Every test file our fork adds or changes. Airlock's other tests run in the fork, not here: some depend on tight timing
  # and fail on a busy machine. Slow, so only in "nix flake check", not when a server is built.
  tests = airlock.overrideAttrs (old: {
    pname = "airlock-warden-tests";
    nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.python3 ];
    buildPhase = ''
      npm_config_nodedir=${nodejs} npm rebuild better-sqlite3 --build-from-source
      ours=$({ diff -rqN ${upstream}/test test || true; } | awk '{ print $4 }' | grep '\.test\.ts$'); [ -n "$ours" ]; echo "$ours"
      HOME=$PWD npx --no-install vitest run --testTimeout=60000 --hookTimeout=60000 $ours
    '';
    installPhase = "touch $out";
  });
}
