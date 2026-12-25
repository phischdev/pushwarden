# Dockers Standardprofil plus die Aufrufe, mit denen Chromium seine eigene Sandbox baut (unprivilegierte Namensräume).
# Ohne sie bliebe nur --no-sandbox: Eine Lücke im Renderer läge dann direkt neben dem Prozess, der Passwörter tippt.
{ pkgs }:
let
  standard = pkgs.fetchurl {
    url = "https://raw.githubusercontent.com/moby/profiles/seccomp/v0.1.0/seccomp/default.json";
    hash = "sha256-AVNvHR35OK5hHrog1jSeDeepm27N7hVJQnoLAbgwHig=";
  };
in
pkgs.runCommand "login-browser-seccomp.json" { nativeBuildInputs = [ pkgs.jq ]; } ''
  jq '.syscalls += [{ names: ["clone", "clone3", "unshare", "setns", "chroot"], action: "SCMP_ACT_ALLOW" }]' ${standard} > $out
''
