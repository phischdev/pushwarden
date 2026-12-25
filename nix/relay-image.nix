# Small relay (socat) between the realm and the network "upstream" (MCP server, agents), see realm/compose.yaml.
# A single program in the image, no shell. Target and port are set per container in the Compose file.
{ pkgs }:
pkgs.dockerTools.buildLayeredImage {
  name = "local/warden-relay";
  tag = "nix";
  config = {
    Entrypoint = [ (pkgs.lib.getExe' pkgs.socat "socat") ];
    User = "10015:10015";
  };
}
