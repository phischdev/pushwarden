# Die Netze der Login-Module kommen nicht an den Server selbst, auch nicht an Ports, die die Firewall sonst erlaubt.
# Ihre Bridges heißen dafür alle wlogin-… (realm/login.yaml). Dockers gateway_mode "isolated" ginge nicht: Ohne Adresse
# auf der Bridge verwirft NixOS' Reverse-Path-Filter auch den Verkehr zwischen den Containern (nachgestellt 19.12.2026).
{
  networking.firewall.extraCommands = "ip46tables -I nixos-fw 1 -i wlogin-+ -j DROP";
}
