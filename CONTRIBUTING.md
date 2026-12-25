# Contributing

Bug reports and questions are welcome. Before a larger change, please open an issue first: this project wants to stay small, and changes to the gateway should go to [Airlock](https://github.com/airlock-dev/airlock) whenever they are useful there.

## Tests

| What | Command |
|---|---|
| App and configuration (`warden render`) | `go test ./...` |
| App, browser code | `node --test internal/web/testdata/*.test.mjs` |
| Airlock patches | `nix flake check` |
| Login modules | `cd login && npm ci --ignore-scripts && npm run typecheck && npm test` |
| Everything together | `compose/e2e/run.sh` |

`nix develop` provides Go, gcc and Node.

Many comments in the code are still German. New comments are English; translate the ones around your change if you like.
