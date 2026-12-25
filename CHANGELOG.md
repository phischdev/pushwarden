# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [Semantic Versioning](https://semver.org/). While we are at 0.x, a minor version may change the configuration; the entry then says how to migrate.

## [Unreleased]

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
