# Das Programm warden (Freigabe-App, Ausgang, render) aus diesem Repo. Statisch, läuft im Image und auf dem Host.
{ pkgs, quelle }:
(pkgs.buildGoModule.override { go = pkgs.go_1_26; }) {
  pname = "warden";
  version = quelle.shortRev or "dirty";
  # Nur der Go-Teil: Änderungen an Nix-Dateien oder Realm bauen die App nicht neu.
  src = pkgs.lib.fileset.toSource { root = ../.; fileset = pkgs.lib.fileset.unions [ ../go.mod ../go.sum ../cmd ../internal ]; };
  # Ändert sich go.sum: auf lib.fakeHash setzen, bauen, "got" eintragen.
  vendorHash = "sha256-jdelCwQTP/jh35es7ho681y6MJvOZzE5oI5Ka1VnEb8=";
  subPackages = [ "cmd/warden" ];
  env.CGO_ENABLED = 0;
  ldflags = [ "-s" "-w" ];
  # Die Tests laufen beim Entwickeln. Einige prüfen Zeitabläufe und sollen hier keinen Serverbau aufhalten.
  doCheck = false;
  meta.mainProgram = "warden";
}
