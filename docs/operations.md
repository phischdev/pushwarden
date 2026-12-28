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

Read the [changelog](../CHANGELOG.md) and make a backup first. After an update to 0.2, an older version cannot open the app's database any more; the backup is the only way back. The same goes for going back from 0.2.1 to 0.2.0: without the backup, 0.2.0 starts, but none of your blocks apply.

```bash
git pull
./warden apply
```

Rules, passkeys and the log stay. Calls that are waiting are cancelled.

**New Airlock version (maintainers):** see [The Airlock fork](#the-airlock-fork-maintainers).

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

## The Airlock fork (maintainers)

The gateway is built from [phischdev/airlock](https://github.com/phischdev/airlock). Which branch holds what is in [patches.md](patches.md#changes). The branches build on each other:

```
main            Airlock's main, unchanged
feat/…, fix/…   the pull requests, each starts at main
patch/base      main with all pull requests merged
patch/…         our other changes, one commit each, in the order of patches.md
pushwarden      the same commit as the last patch/… branch
```

**Move to a new Airlock** (the occasional larger rebase):

1. Update `main`, then rebase the branches of the open pull requests onto it. A merged pull request loses its branch.
2. Note the old base, build the new one, and move the stack with all its branches in one go:
   ```bash
   old=$(git rev-parse patch/base)
   git switch -C patch/base main && git merge --no-ff feat/grant-call-scope   # and the other pull requests, one by one
   git rebase --update-refs --onto patch/base "$old" patch/event-blocks
   git branch -f pushwarden patch/event-blocks
   ```
   Some pull requests touch the same lines. `git show --remerge-diff <old merge>` shows how the conflict was solved last time.
3. Run all tests of the fork (`npx vitest run`) and `npx tsc --noEmit`. Compare the stack before and after with `git range-diff`.
4. Tag the result: `git tag pushwarden-<date> pushwarden`. Never move or delete such a tag: older versions of PushWarden are built from it, and after a rebase nothing else keeps the commit.
5. Push the tag and the branches.
6. Here: put the new commit into `realm/airlock/Dockerfile` and the new `hash` into `nix/airlock.nix`, also `npmDepsHash` if Airlock's lock file changed. If the base moved, change `upstream` there as well. Nix names the right values when they are wrong. **Change the hash whenever the commit changes**, otherwise Nix may keep using the old source.
7. Run `nix flake check` and `compose/e2e/run.sh`.

**Change one of our branches:** on `patch/event-blocks`, `git rebase -i --update-refs patch/base`, amend the one commit, then go on with step 3 and set `pushwarden` again. A new change is one more commit and branch at the end.

CI fails if the commit in the Dockerfile has no `pushwarden-…` tag in the fork, so the tag has to be pushed first.
