# Contributing

Bug reports and questions are welcome. Before a larger change, please open an issue first: this project wants to stay small, and changes to the gateway should go to [Airlock](https://github.com/airlock-dev/airlock) whenever they are useful there.

## Tests

| What | Command |
|---|---|
| App and configuration (`warden render`) | `go test ./...` |
| App, browser code | `node --test internal/web/testdata/*.test.mjs` |
| Airlock fork, configuration | `nix flake check` |
| Login modules | `cd login && npm ci --ignore-scripts && npm run typecheck && npm test` |
| `./warden` command | `/bin/bash compose/e2e/wrapper.test.sh` (no Docker needed; on macOS this is bash 3.2) |
| Shell scripts | `shellcheck`, see [`ci.yml`](.github/workflows/ci.yml) |
| Everything together | `compose/e2e/run.sh`, with logins `compose/e2e/login.sh`; only in a fresh copy, they refuse to run next to your configuration |

`nix develop` provides Go, gcc and Node.

Comments are in plain English and say why, not what. A release tag builds images only after all CI jobs are green.
