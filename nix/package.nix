# The program warden (approval app, push proxy, render) from this repository. Static, runs in the image and on the host.
{ pkgs, repo }:
(pkgs.buildGoModule.override { go = pkgs.go_1_26; }) {
  pname = "warden";
  version = repo.shortRev or "dirty";
  # Only the Go part, so that changes to Nix files or the realm do not rebuild the app.
  src = pkgs.lib.fileset.toSource { root = ../.; fileset = pkgs.lib.fileset.unions [ ../go.mod ../go.sum ../cmd ../internal ]; };
  # When go.sum changes: set to lib.fakeHash, build, enter the value after "got".
  vendorHash = "sha256-jdelCwQTP/jh35es7ho681y6MJvOZzE5oI5Ka1VnEb8=";
  subPackages = [ "cmd/warden" ];
  env.CGO_ENABLED = 0;
  ldflags = [ "-s" "-w" ];
  # The tests run during development and in CI. Some check timing and should not hold up a server build.
  doCheck = false;
  meta.mainProgram = "warden";
}
