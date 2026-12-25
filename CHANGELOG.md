# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [Semantic Versioning](https://semver.org/). While we are at 0.x, a minor version may change the configuration; the entry then says how to migrate.

## [Unreleased]

## [0.2.0] - 2026-12-26

Gateway: Airlock 0.4.1 with nineteen patches, one of them new ([list](docs/patches.md)). There was no 0.1.2.

**Make a backup before you update** ([how](docs/operations.md#backup)). The app's database is converted at the first start; an older version cannot open it afterwards.

### Security
- A `deny` in `airlock.yaml` that is not a list, for example `deny: "github/delete_repo"`, was dropped without a word. `apply` now stops and names the agent. **Check your file if you wrote one like that.**
- If the emergency stop could not be saved (for example, disk full), lifting a block and adding a passkey still worked, with your passkey. Both are now refused, and the stop can be lifted again without a restart.
- Removing a passkey needs a passkey. Before, an open signed-in device was enough. It also works during an emergency stop.
- If an agent that speaks MCP 2025-11-25 gives up a waiting call, the request disappears. Before, it stayed on your phone, and approving it late still ran the call.
- The emergency stop no longer waits for a block that is being lifted while Airlock is slow. It cancels the lifting instead.
- The MCPJungle example no longer publishes MCPJungle's port, which led past PushWarden for every program on the same machine.
- Login modules: a rejected one-time code or passkey now counts toward the pause after three failures, like a wrong password.
- Login modules: the logs keep only the host of an address an agent searched for, not its path or query, which can hold tokens.
- NixOS: the login modules do not build when the NixOS firewall is off, because their network rules depend on it.
- The app sends an HSTS header when its address is a public https address.
- The bundled Caddy runs with a read-only file system and limits. Caddy, Go and the images of the MCPJungle example are pinned by digest, so their security updates now come with PushWarden releases.

### Fixed
- `./warden apply` works with the bash 3.2 of macOS.
- `./warden apply` fails when restarting the gateway fails, and the next `apply` makes up for it. It used to report success.
- `./warden` uses `compose.override.yaml`. Before, the MCPJungle example never started MCPJungle.
- `./warden` refuses unknown options and extra arguments instead of ignoring them.
- An empty secret file is an error instead of an empty secret.
- The page no longer waits forever for an answer. If it is unclear whether an action took effect, it says so and, where it can, loads the current state.
- "Cancel" works in every passkey prompt until the answer is sent.
- If Airlock's answer is lost while a rule is being lifted, the app checks whether the rule is gone and says so if it cannot tell.
- The log shows the right agent, tool and session for requests approved along with another one, call chains of any depth, and calls with very long arguments. The "You" filter also finds decisions below another call.
- Rules and clients show the new state right after a change.
- A database error no longer looks like a sign-out.
- Slow or closed pages no longer hold up the Rules and Catalog tabs for others.
- Login with Bitwarden: names without a match cause at most one sync every 30 seconds.
- NixOS: `services.warden.login` works together with `services.warden.render`.

### Changed
- Everything is in English: code, logs, messages, and the values stored in the database.
- `domain` no longer accepts an IP address, because passkeys do not work with one.
- `warden tools` leaves out tool names with unusual characters and quotes ambiguous ones.
- Login modules: `gateway_unavailable` tells an outage of the gateway apart from a refusal.

### Upgrading from 0.1
- Back up first, see above. Passkeys, sessions, rules and an active emergency stop stay.
- If you read the logs with a program: log fields are now English, for example `err` instead of `fehler`, `result` instead of `ergebnis`, `address` instead of `adresse`.
- `warden egress` is the new name of `warden ausgang`; the old one still works.
- NixOS: the folder `/etc/realms/warden/harmlos` is now `harmless`, the script `anfrage.sh` is now `test-request.sh`. The first update rebuilds the gateway image once (several minutes, about 3 GB of disk for a while).

### Not tested
- Safari, iPhone and a hardware passkey with this version; the browser tests use Chromium and a virtual passkey.
- A real Bitwarden account in the Compose setup, and the login browser image on arm64.

## [0.1.1] - 2026-12-25

Gateway: Airlock 0.4.1 with eighteen patches, three of them new ([list](docs/patches.md)).

### Security
- Only an explicit approval lets a call run. A cancelled or unknown result ends the call; we know of no way to reach that case in 0.1.0 ([PR #227](https://github.com/airlock-dev/airlock/pull/227) upstream).
- `_meta` that an agent adds to a call no longer reaches the MCP server, because you do not see it when you approve ([PR #226](https://github.com/airlock-dev/airlock/pull/226)).
- CLI tools (`clis`) no longer get the gateway's environment, which holds your secrets ([PR #225](https://github.com/airlock-dev/airlock/pull/225)).

### Changed
- Session IDs have a key of their own instead of the management secret ([PR #232](https://github.com/airlock-dev/airlock/pull/232)). Replacing that secret no longer ends your rules for a session.

### Upgrading from 0.1.0
- Compose, and NixOS with `render`: nothing to do, `./warden apply` creates the key. Rules for "this session" made with 0.1.0 stop matching once; you are asked again. All other rules stay.
- NixOS with your own `airlockConfig`: add `server.session_id_key` with a random value of its own. The build stops and says so if it is missing.
- If a server needs `_meta` from the agent, set `forward_meta: true` for it. If a CLI tool needs a variable, name it under `env`, or set `inherit_env: true`.

## [0.1.0] - 2026-12-25

First public release. Tested end to end with invented data; no external security audit. Read [SECURITY.md](SECURITY.md) first.

### Added
- Gateway: Airlock 0.4.1 with fifteen patches ([list](docs/patches.md))
- App: requests, push, passkey approval, rules, log, emergency stop
- Docker Compose setup: servers, services and agents in `airlock.yaml` in Airlock's own format, three settings in `warden.yaml`
- NixOS module
- Experimental, off by default: logins for agents with `secret-store` and `browser-login`, set up with `./warden login`

### Known gaps
- Agent-supplied `_meta` reaches the MCP server but is not shown with the request ([PR #226](https://github.com/airlock-dev/airlock/pull/226) upstream). Do not connect servers that act on `_meta`.
- CLI tools (`clis` in `airlock.yaml`) would inherit the gateway's environment, including credentials ([PR #225](https://github.com/airlock-dev/airlock/pull/225)). Do not add any.
- Signing in to MCP servers with OAuth is passed through but not tested.
- The quickstart builds its images locally; it does not use the published ones yet.
