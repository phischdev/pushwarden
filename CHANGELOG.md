# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [Semantic Versioning](https://semver.org/). While we are at 0.x, a minor version may change the configuration; the entry then says how to migrate.

## [Unreleased]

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
