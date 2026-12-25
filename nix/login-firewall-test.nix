# Checks login-firewall.nix with the real NixOS firewall, in a network namespace of its own, without root and without KVM:
#   nix run --impure --expr '(builtins.getFlake "git+file://'$PWD'").inputs.nixpkgs.legacyPackages.x86_64-linux.callPackage ./nix/login-firewall-test.nix { }'
# Expected: "login: closed" and "other: OPEN".
{ lib, nixos, writeShellScriptBin, iproute2, iptables, socat, coreutils, bash, util-linux, gnugrep, kmod, procps }:
let
  system = nixos { imports = [ ./login-firewall.nix ]; boot.isContainer = true; system.stateVersion = "25.11"; networking.firewall.allowedTCPPorts = [ 2222 ]; };
  start = lib.head (lib.splitString " " (lib.removePrefix "@" system.config.systemd.services.firewall.serviceConfig.ExecStart));
in
writeShellScriptBin "login-firewall-test" ''
  export PATH=${lib.makeBinPath [ iproute2 iptables socat coreutils bash util-linux gnugrep kmod procps ]}
  exec unshare -rnm bash ${./login-firewall-test.sh} ${start}
''
