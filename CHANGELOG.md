# Changelog

Format: [Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Versions follow [Semantic Versioning](https://semver.org/). While we are at 0.x, a minor version may change the configuration; the entry then says how to migrate.

## [Unreleased]

### Added
- Gateway: Airlock 0.4.1 with fifteen patches ([list](docs/patches.md))
- App: requests, push, passkey approval, rules, log, emergency stop
- Docker Compose setup: servers, services and agents in `airlock.yaml` in Airlock's own format, three settings in `warden.yaml`
- NixOS module
- Experimental, off by default: logins for agents with `secret-store` and `browser-login`, set up with `./warden login`
