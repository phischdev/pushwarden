# Chromium in which browser-login signs in. From nixpkgs, so security updates come with the system.
# Agents do not reach it. It gets to the internet only through the egress proxy (realm/login.yaml).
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
      # only in its own network namespace; the relay login-browser-cdp passes it on
      "--remote-debugging-port=9222"
      "--user-data-dir=/tmp/profile"
      # localhost too goes to the proxy, which refuses it
      "--proxy-server=http://login-egress:3128"
      "--proxy-bypass-list=<-loopback>"
      # otherwise WebRTC would use UDP and go around the proxy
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
