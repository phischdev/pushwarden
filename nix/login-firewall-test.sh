# shellcheck shell=bash
# Runs in "unshare -rnm": a network of its own, the firewall of the server stays untouched. $1 = firewall-start from NixOS
set -e; ip link set lo up; mount -t tmpfs t /run; mkdir -p /run/netns
bash "$1" >/run/fw.log 2>&1 || { echo "firewall-start fails:"; tail -5 /run/fw.log; }
socat TCP-LISTEN:2222,fork,reuseaddr OPEN:/dev/null & s=$!
n=0; for name in wlogin-a br-other; do n=$((n+1)); ip netns add c$n; ip link add $name type bridge; ip addr add 10.9.$n.1/24 dev $name; ip link set $name up
ip link add v$n type veth peer name e$n netns c$n; ip link set v$n master $name up; ip -n c$n addr add 10.9.$n.2/24 dev e$n; ip -n c$n link set e$n up; done; sleep 2
failed=0
try() { if ip netns exec "c$1" socat -u OPEN:/dev/null "TCP:10.9.$1.1:2222,connect-timeout=3" 2>/dev/null; then r=OPEN; else r=closed; fi; echo "$2: $r"; [ $r = "$3" ] || failed=1; }
try 1 login closed; try 2 other OPEN; kill $s; exit $failed
