# Kleine Durchreiche (socat) zwischen dem Realm warden und dem Netz upstream (MCP-Server, Agenten), siehe compose.yaml.
# Nur ein Programm im Image, keine Shell. Ziel und Port stehen je Container in compose.yaml.
{ pkgs }:
pkgs.dockerTools.buildLayeredImage {
  name = "local/warden-relay";
  tag = "nix";
  config = {
    Entrypoint = [ (pkgs.lib.getExe' pkgs.socat "socat") ];
    User = "10015:10015";
  };
}
