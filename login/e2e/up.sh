#!/usr/bin/env bash
# Builds images and test data, renders realm/login.yaml like nix/login.nix does, starts everything.
# STORE=bitwarden uses the official CLI with a Vaultwarden of its own instead of the file vault.
# Needs the image wl-airlock:test (README). SKIP_BUILD=1 takes the images that are loaded already.
set -euo pipefail; cd "$(dirname "$0")"; mkdir -p data/store; repo=$(cd ../.. && pwd)
img() { nix build --no-link --print-out-paths --impure --expr "let f=builtins.getFlake \"git+file://$repo\"; p=f.inputs.nixpkgs.legacyPackages.x86_64-linux; in import ./nix/$1 ({pkgs=p;} // ${2:-{\}})"; }
if [ -z "${SKIP_BUILD:-}" ]; then (cd "$repo"; for i in login-image login-browser-image relay-image; do docker load -q -i "$(img $i.nix)"; done; [ "${STORE:-}" != bitwarden ] || docker load -q -i "$(img login-image.nix "{bitwarden=true;}")"; cp -f "$(img login-browser-seccomp.nix)" login/e2e/data/seccomp.json); fi
rm -f data/bitwarden data/bw-account.json; [ "${STORE:-}" != bitwarden ] || touch data/bitwarden
N="docker run --rm -u $(id -u):$(id -g) -v $PWD/..:/w -w /w node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb"
$N node e2e/make-data.ts; mv data/vault.jwe data/store/; chmod 777 data/store
docker run --rm -u "$(id -u):$(id -g)" -v "$PWD/data:/d" node:22-bookworm@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e sh -c '
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 30 -subj /CN=shop.test -addext "subjectAltName=DNS:shop.test,DNS:www.shop.test,DNS:app.shop.test,DNS:evil.test,DNS:inside.test,DNS:vault.test" -keyout /d/tls.key -out /d/tls.crt 2>/dev/null
  chmod 644 /d/tls.key; echo "SPKI=$(openssl x509 -in /d/tls.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | openssl base64)" > /d/compose.env'
echo "CHROMIUM=$(docker image inspect local/warden-login-browser:nix -f '{{index .Config.Entrypoint 0}}')" >> data/compose.env
net() { echo "  agent-$1: { internal: true, name: wl-login-$1, ipam: { config: [{ subnet: 10.231.$2.0/24 }] } }"; }
D=$PWD/data; sed -e "s|bridge.name: wlogin-|bridge.name: wltest-|;s|@storeDir@|$D/store|;s|@storeToken@|$D/store.token|;s|@recipients@|$D/recipients.json|;s|@loginToken@|$D/login.token|;s|@serviceToken@|$D/service.token|" \
  -e "s|@privateKey@|$D/browser-login.key.json|;s|@agentBrowsers@|$D/agent-browsers.json|;s|@seccomp@|$D/seccomp.json|;s|@agentNetworks@|, agent-agent-a: {}, agent-rogue: {}|;s|@serverAddresses@|11.231.0.99|;s|@agentNetworkDefinitions@|$(net agent-a 2)\\n$(net rogue 3)|" \
  -e "s|@node@|$(docker image inspect local/warden-login:nix -f '{{index .Config.Entrypoint 0}}')|g" ../../realm/login.yaml > data/login.yaml
sed "s|@vaultKey@|$D/vault.key|" ../../realm/login-store-file.yaml > data/store.yaml
if [ -f data/bitwarden ]; then
  rm -f data/run/session/key data/store/bitwarden/data.json # from the last run: "before the setup" must really be before
  mkdir -p data/run/session data/store/bitwarden; chmod 777 data/run data/run/session data/store/bitwarden; rm -rf data/vw; mkdir data/vw; chmod 777 data/vw
  sed "s|bridge.name: wlogin-|bridge.name: wltest-|;s|@sessionDir@|$D/run/session|;s|@serverAddresses@|11.231.0.99|;s|@bitwardenHosts@|vault.test|" ../../realm/login-store-bitwarden.yaml > data/store.yaml
  echo "VAULTWARDEN=$(nix build --no-link --print-out-paths --impure --expr "(builtins.getFlake \"git+file://$repo\").inputs.nixpkgs.legacyPackages.x86_64-linux.vaultwarden")" >> data/compose.env
fi
. ./lib.sh; $DC up -d 2>&1 | tail -1; for _ in $(seq 60); do [ "$(call agent-a "$H" liste 2>/dev/null)" = "200 browser-login_find, browser-login_login, secrets_search" ] && break; sleep 1; done; $DC ps -a --format '{{.Name}} {{.Status}}'
