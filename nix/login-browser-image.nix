# Chromium, in dem browser-login sich anmeldet. Aus nixpkgs, damit Sicherheitsupdates mit dem System kommen.
# Agenten erreichen es nicht. Ins Internet geht es nur über den Egress-Proxy (realm/login.yaml).
{ pkgs }:
let
  inherit (pkgs) lib;
in
pkgs.dockerTools.buildLayeredImage {
  name = "local/warden-login-browser";
  tag = "nix";
  config = {
    Entrypoint = [
      (lib.getExe pkgs.chromium)
      "--headless=new"
      # nur im eigenen Netz-Namensraum; nach außen reicht es das Relais login-browser-cdp durch
      "--remote-debugging-port=9222"
      "--user-data-dir=/tmp/profile"
      # auch localhost über den Proxy, der es ablehnt
      "--proxy-server=http://login-egress:3128"
      "--proxy-bypass-list=<-loopback>"
      # WebRTC spräche sonst per UDP am Proxy vorbei
      "--force-webrtc-ip-handling-policy=disable_non_proxied_udp"
      "--no-first-run" "--no-default-browser-check" "--disable-background-networking" "--disable-component-update"
      "--disable-default-apps" "--disable-sync" "--disable-features=Translate" "--password-store=basic"
      "--disable-dev-shm-usage"
    ];
    Cmd = [ "about:blank" ];
    User = "10018:10018";
    Env = [ "HOME=/tmp" "FONTCONFIG_FILE=${pkgs.makeFontsConf { fontDirectories = [ pkgs.dejavu_fonts pkgs.noto-fonts-color-emoji ]; }}" ];
  };
}
