# Airlock mit den Warden-Patches, mit Nix gebaut. Läuft NICHT im Realm (dort baut Docker, realm/airlock/Dockerfile),
# sondern prüft nur: Passen die Patches, und nimmt genau diese Airlock-Version die Konfiguration an?
# Der Commit steht allein im Dockerfile, damit beide nie auseinanderlaufen.
{ pkgs }:
let
  inherit (pkgs) lib;
  dockerfile = builtins.readFile ../realm/airlock/Dockerfile;
  rev = lib.head (lib.splitString " " (lib.elemAt (lib.splitString "airlock.git#" dockerfile) 1));
  # Reihenfolge wie im Dockerfile
  patches = [ "session-in-request" "grant-this-call" "deny-grants" "policy-view" "audit-pages" "list-rules" "forward-cancel" "stable-session" "approval-receipt"
    "tool-groups-config" "tool-groups-resolve" "tool-groups-decide" "tool-groups-names" "tool-groups-grants" "call-chain"
    "gate-unknown-result" "forward-meta" "cli-env" ];
  nodejs = pkgs.nodejs_22;

  airlock = pkgs.buildNpmPackage {
    pname = "airlock-warden";
    version = builtins.substring 0 7 rev;
    src = pkgs.fetchFromGitHub { owner = "airlock-dev"; repo = "airlock"; inherit rev; hash = "sha256-+CtzTSvQVidW2EZLIDxT0qfEmkMxNCJ4L6ewIWL1sLA="; };
    npmDepsHash = "sha256-g4+vPPuDGqkfrtgMyBe3MilxWr/7xql7zlYXQoeqzd0=";
    patches = map (n: ../realm/airlock + "/${n}.patch") patches;
    inherit nodejs;
    # Wie im Dockerfile: kein Paket führt beim Installieren eigenen Code aus.
    npmFlags = [ "--ignore-scripts" ];
    npmRebuildFlags = [ "--ignore-scripts" ];
    buildPhase = "runHook preBuild; npx --no-install tsc; runHook postBuild";
    installPhase = "mkdir $out; cp -r dist node_modules package.json $out/";
    dontFixup = true;
  };
in
{
  inherit airlock rev patches;

  # renderCheck: warden render mit einem Platzhalter-Geheimnis und ohne Tokens, dann config check --strict.
  renderCheck = { warden, wardenYaml, providersYaml }: pkgs.runCommand "warden-render-check" { } ''
    mkdir in; cp ${wardenYaml} in/warden.yaml
    echo platzhalter-platzhalter-platzhalter-platzhalter > secret
    ${lib.getExe warden} render -input in/warden.yaml -airlock ${providersYaml} -hashes none.json -secret secret -output airlock.yaml
    for v in $(grep -v '^ *#' airlock.yaml | grep -oE '\$\{[A-Z0-9_]+\}' | tr -d '${"$"}{}' | sort -u); do
      export "$v=platzhalter-platzhalter-platzhalter-platzhalter"
    done
    HOME=$PWD ${lib.getExe nodejs} ${airlock}/dist/index.js config check --strict --config airlock.yaml | tee $out
    ${lib.getExe pkgs.yq-go} -o=json airlock.yaml > airlock.json; ${lib.getExe nodejs} ${./login-lock.mjs} airlock.json
  '';

  # configCheck TEXT: Airlocks eigene Prüfung (config check --strict) beim Bauen. Schlägt sie nach einem
  # Airlock-Update fehl, entsteht gar kein neues System. Geheimnisse sind hier Platzhalter.
  configCheck = text: pkgs.runCommand "airlock-config-check" { inherit text; passAsFile = [ "text" ]; } ''
    sed -E 's/token_sha256: "[^"]*"/token_sha256: "${lib.concatStrings (lib.genList (_: "0") 64)}"/' "$textPath" > airlock.yaml
    for v in $(grep -v '^ *#' airlock.yaml | grep -oE '\$\{[A-Z0-9_]+\}' | tr -d '${"$"}{}' | sort -u); do
      export "$v=platzhalter-platzhalter-platzhalter-platzhalter"
    done
    HOME=$PWD ${lib.getExe nodejs} ${airlock}/dist/index.js config check --strict --config airlock.yaml | tee $out
    ${lib.getExe pkgs.yq-go} -o=json airlock.yaml > airlock.json; ${lib.getExe nodejs} ${./login-lock.mjs} airlock.json
  '';

  # Tests der Patches (dauert, darum nur in "nix flake check", nicht im Serverbau).
  patchTests = airlock.overrideAttrs (old: {
    pname = "airlock-warden-tests";
    nativeBuildInputs = old.nativeBuildInputs ++ [ pkgs.python3 ];
    buildPhase = ''
      npm_config_nodedir=${nodejs} npm rebuild better-sqlite3 --build-from-source
      HOME=$PWD npx --no-install vitest run --testTimeout=60000 --hookTimeout=60000 test/warden-*.test.ts test/stable-session-ids.test.ts test/middleware/core-middlewares.test.ts test/cli-adapter.test.ts
    '';
    installPhase = "touch $out";
  });
}
