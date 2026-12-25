# Airlock with the Warden patches, built with Nix. Not what runs in the realm (Docker builds that, realm/airlock/Dockerfile).
# It only answers: do the patches apply, and does exactly this Airlock version accept the configuration?
# The commit stands in the Dockerfile alone and the patches in realm/airlock/series alone, so both builds stay the same.
{ pkgs }:
let
  inherit (pkgs) lib;
  dir = ../realm/airlock;
  dockerfile = builtins.readFile (dir + "/Dockerfile");
  rev = lib.head (lib.splitString " " (lib.elemAt (lib.splitString "airlock.git#" dockerfile) 1));

  series = lib.filter (l: l != "" && !lib.hasPrefix "#" l) (lib.splitString "\n" (builtins.readFile (dir + "/series")));
  unlisted = lib.subtractLists series (lib.filter (lib.hasSuffix ".patch") (lib.attrNames (builtins.readDir dir)));
  patches = assert lib.assertMsg (unlisted == [ ]) "realm/airlock/series does not name: ${toString unlisted}";
    map (lib.removeSuffix ".patch") series;
  nodejs = pkgs.nodejs_22;

  airlock = pkgs.buildNpmPackage {
    pname = "airlock-warden";
    version = builtins.substring 0 7 rev;
    src = pkgs.fetchFromGitHub { owner = "airlock-dev"; repo = "airlock"; inherit rev; hash = "sha256-+CtzTSvQVidW2EZLIDxT0qfEmkMxNCJ4L6ewIWL1sLA="; };
    npmDepsHash = "sha256-g4+vPPuDGqkfrtgMyBe3MilxWr/7xql7zlYXQoeqzd0=";
    patches = map (n: dir + "/${n}.patch") patches;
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
  inherit airlock rev patches;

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

  # The tests inside the patches. Slow, so only in "nix flake check", not when a server is built.
  patchTests = airlock.overrideAttrs (old: {
    pname = "airlock-warden-tests";
    nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.python3 ];
    buildPhase = ''
      npm_config_nodedir=${nodejs} npm rebuild better-sqlite3 --build-from-source
      HOME=$PWD npx --no-install vitest run --testTimeout=60000 --hookTimeout=60000 test/warden-*.test.ts test/stable-session-ids.test.ts test/legacy-cancel.test.ts test/middleware/core-middlewares.test.ts test/cli-adapter.test.ts
    '';
    installPhase = "touch $out";
  });
}
