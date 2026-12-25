# Operations

Commands are run in `compose/`. `./warden` is a short shell script around `docker compose`; nothing is installed on the host.

| | |
|---|---|
| `./warden apply` | check and apply `airlock.yaml` and `warden.yaml`, build if needed |
| `./warden token <agent>` | new token; the old one stops working after the next `apply` |
| `./warden tools <server>` | list a server's tools as a draft for `tool_groups` in `airlock.yaml` |
| `./warden passkey` | one-time code for a new passkey |
| `./warden logs [service]` | services: `gateway`, `app`, `net`, `caddy`, `demo` |
| `./warden stop` | stop everything, keep the data |

## Update

Read the [changelog](../CHANGELOG.md) and make a backup first. After an update to 0.2, an older version cannot open the app's database any more; the backup is the only way back.

```bash
git pull
./warden apply
```

Rules, passkeys and the log stay. Calls that are waiting are cancelled.

**New Airlock version (maintainers):** change the commit in `realm/airlock/Dockerfile`, rebase the patches (their list and order: `realm/airlock/series`), then run `nix flake check` and `compose/e2e/run.sh`.

**Base images (maintainers):** all images are pinned by digest, so security updates of Caddy, Go, Node and Debian arrive only when a digest here changes. Look for new ones before each release.

## Backup

| Volume or file | Contains | Back it up? |
|---|---|---|
| `airlock.yaml`, `warden.yaml`, `secrets.env` | your configuration, credentials for MCP servers | yes, encrypted |
| `warden_app-data` | passkeys (public keys), devices, push key | yes |
| `warden_gateway-data` | rules, audit log with arguments | yes, encrypted |
| `warden_state` | management secret, session key, hashes of the agents' tokens | yes, otherwise every agent needs a new token |
| `warden_config` | generated | no |

Stop the services so that the databases are consistent:

```bash
./warden stop
umask 077
docker run --rm --user 0 -v warden_app-data:/v/app:ro -v warden_gateway-data:/v/gateway:ro -v warden_state:/v/state:ro \
  --entrypoint tar warden-gateway -C /v -cz . > backup.tar.gz
./warden apply
```

To restore into empty volumes, keep the numeric owners:

```bash
docker run --rm -i --user 0 -v warden_app-data:/v/app -v warden_gateway-data:/v/gateway -v warden_state:/v/state \
  --entrypoint tar warden-gateway -C /v --numeric-owner -xz < backup.tar.gz
```

## Troubleshooting

| Problem | Cause and fix |
|---|---|
| The browser offers no passkey | The page is not on HTTPS with a valid certificate, or the address is not exactly `domain`. |
| Code rejected | It works once, for 10 minutes. Get a new one: `./warden passkey`. |
| No notifications on the iPhone | Open the app from the home screen, not in Safari, then turn them on under Settings. Needs iOS 16.4 or later. |
| The push arrives but the page does not open | The phone cannot reach the server. With Tailscale: is it connected? |
| The agent gets 401 | Wrong token, or `./warden apply` was not run after `./warden token`. The client name is part of the address. |
| The agent does not see a tool | Its service is not listed under the agent's `services` in `airlock.yaml`, or `match` does not cover it. A tool in no level is listed as unsorted and refused: sort it into a level. |
| `Tool not available` | The same, or the agent uses the server's original name. |
| The request disappears before you answer | The client gave up. Raise its timeout: [clients.md](clients.md). |
| `container … is unhealthy` | `./warden logs gateway`. Often an MCP server address or a value missing in `secrets.env`. |
| Lost a device | **Emergency stop**, then sign in with your other passkey and remove the lost one under Settings. That works while the stop is on. |
| Lost every passkey | `./warden passkey` on the server, then remove the lost ones under Settings. |
