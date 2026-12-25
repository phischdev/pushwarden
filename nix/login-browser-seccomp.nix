# Docker's default profile plus the calls with which Chromium builds its own sandbox (unprivileged namespaces).
# Without them only --no-sandbox would be left: a hole in the renderer would sit right next to the process that types passwords.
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
