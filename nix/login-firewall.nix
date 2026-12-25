# The networks of the login modules do not reach the server itself, not even ports that the firewall opens otherwise.
# That is why all their bridges are called wlogin-… (realm/login.yaml). Docker's gateway_mode "isolated" is no way out:
# without an address on the bridge, NixOS' reverse path filter also drops the traffic between the containers.
{ config, ... }:
{
  networking.firewall.extraCommands = "ip46tables -I nixos-fw 1 -i wlogin-+ -j DROP";
  # With the firewall off, NixOS ignores the line above without a word. (With nftables, NixOS itself refuses extraCommands.)
  assertions = [{
    assertion = config.networking.firewall.enable;
    message = "services.warden.login needs networking.firewall.enable = true: without the NixOS firewall, the login browser and the agents' browser networks reach every service on this server.";
  }];
}
