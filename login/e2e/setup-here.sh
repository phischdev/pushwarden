# Runs nix/bitwarden-setup.sh against the test setup; started by run-bitwarden.sh with sudo, for the owners of the files.
# In a mount namespace of its own, so that no credential.secret appears on this server.
set -euo pipefail; cd "$(dirname "$0")"; mount -t tmpfs t /var/lib/systemd
PROJECT=wl SERVER=https://vault.test RUN_DIR=$PWD/data/run DATA_DIR=$PWD/data/store/bitwarden CRED=$PWD/data/run/session.cred
EXTRA=(-v "$PWD/data/tls.crt:/ca.crt:ro" -e NODE_EXTRA_CA_CERTS=/ca.crt)
. ../../nix/bitwarden-setup.sh
systemd-creds decrypt --name=bitwarden-session "$CRED" - | cmp - "$RUN_DIR/session/key" && echo "credential ok"
