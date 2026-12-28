# warden-login

> **Experimental.** Tested with invented data and a test site; one real login has worked, with the NixOS module and Bitwarden. The Compose variant has seen test data only.

Two exchangeable services behind PushWarden's gateway (Airlock) that let an agent log in to a website without ever seeing a password. You approve every login on your phone; the agent gets the session in its own browser, never the credentials.

```
Agent ── find(query) ─────────────► gateway, asks you ──────► browser-login: name and website of the match
Agent ── login(entry, website) ──► gateway, asks you ──────► browser-login ── secrets/get + receipt ──► gateway ──► secret-store
                                                                  │ passkey / password / TOTP in its own Chromium
                                                                  └── session only ──► the agent's browser
```

**The receipt:** when you approve a login, the gateway hands `browser-login` a random ID (`src/shared/receipt.ts`). It is valid once, and only while this login runs. When `browser-login` redeems it with `secrets/get`, the gateway tells `secret-store` which call you approved. The store opens only the entry with exactly that name and website, otherwise it answers `not_covered`. A compromised `browser-login` therefore cannot read the vault.

| | secret-store | browser-login |
|---|---|---|
| Tools | for agents `search(query)`; for services `resolve(name)`, `get(…)`, `refresh(entry, version)` | `find(query)`, `login(entry, website)` |
| Answer | names; JWE (X25519, AES-256-GCM) only for the calling service | a fixed status word, see `src/browser-login/status.ts` |
| Exchange | `Backend` in `src/secret-store/backend.ts`: Bitwarden through its official CLI, or an encrypted file in the same format | the whole module; `password.ts` wraps [autologin-mcp](https://github.com/olgaysezgin/autologin-mcp) |

Two small helpers come from the same image: `egress` (the login Chromium's only way out: port 443 of public addresses) and `agent-relay` (makes the DevTools port of an agent's browser reachable at a fixed address).

## Docker Compose

Part of the Compose setup in [`compose/`](../compose), off by default. Images: `warden-login` (Node, no shell; [`Dockerfile`](Dockerfile)), `warden-login-browser` (Debian's Chromium; [`browser.Dockerfile`](browser.Dockerfile)) and, for Bitwarden only, `warden-login-bitwarden`. All three build for amd64. `warden-login` and `warden-login-bitwarden` also build for arm64; the browser image has not been built for arm64 yet. Services and networks: [`compose/login.yaml`](../compose/login.yaml).

```bash
cd compose
./warden login init        # builds the images, creates keys and tokens, writes login.env and login.agents
```

Then:

1. **Check `login.env`.** `LOGIN_SERVER_ADDRESSES` lists this machine's addresses (found automatically on Linux). From inside Docker they lead to the machine itself, so the login browser may not open them. `LOGIN_NET` picks the two internal subnets.
2. **Add the configuration.** Merge [`compose/login/airlock.yaml`](../compose/login/airlock.yaml) into `airlock.yaml`: two providers, the tool group `browser-login` (`find` under `read`, `login` under `elevated`), the agent `browser-login` and your own agent with the service `browser-login`. Then every login asks you, for exactly this entry and website. `init` has put the two provider tokens into `secrets.env`; the agent `browser-login` gets its token from `./warden token` when you switch the login on.
3. **Add entries.** Either a file vault: `./warden login entry add < item.json`, `./warden login entry list`, `./warden login entry remove <name>`. An entry has the shape of `bw get item`; the store accepts only `https` addresses:
   ```json
   { "name": "shop", "login": { "uris": [{ "uri": "https://shop.example/login" }], "username": "me", "password": "…", "totp": "otpauth://…" } }
   ```
   Or your Bitwarden account: `./warden login bitwarden https://vault.bitwarden.eu` (or `.com`; a self-hosted server should work but is untested). It asks for your personal API key and your master password in the terminal; the master password is not stored.
4. **Name the agents' browsers** in `login.agents`, one line per agent: `<agent name in airlock.yaml> <address>`, every address in a /24 of its own. `./warden login on` creates an internal network `warden-login-<agent>` for each. On the agent's side, a browser and `agent-relay` join that network; [`compose/login/agent-example.yaml`](../compose/login/agent-example.yaml) shows how. If the agent's browser restarts, restart its relay too.
5. **Switch it on:** `./warden login on`. `./warden login off` removes the containers again and keeps keys and entries.

The agent then calls `browser-login_read_find` with a name or address, and `browser-login_elevated_login` with what `find` returned. You approve both on your phone; the agent's browser is logged in.

**Let `find` run by itself:** like every tool, `find` asks. For one agent, make a rule for the tool in the app when a `find` is waiting. Or put it into `airlock.yaml` and run `./warden apply`:

```yaml
  my-agent: { services: [browser-login], allow: ["browser-login:read"], ask: [browser-login] }
```

`login` keeps asking either way. The rule needs `issued_for: [login]` at `approval_receipt`, as in `login/airlock.yaml`; without it, a rule covers only the same search again. What the agent can then learn without you is under [Limits](#limits).

**What the Compose variant does not do,** unlike the NixOS module: no firewall around the networks, and no test that they stay apart. The NixOS lock that refuses `secrets/get` and a login both on allow (`nix/login-lock.mjs`) does not run here either; the store still refuses every login without a receipt.

**Keep out of backups:** the Docker volumes `login-store` (with Bitwarden: the CLI's data, including its API key in plain text) and `login-session` (Bitwarden's session key, which opens the vault). Whoever has root or the Docker socket on the machine can read the vault.

**Bitwarden's CLI is GPL-3.0.** The image `warden-login-bitwarden` is built on your machine by `./warden login bitwarden`. Do not push or publish it.

**Chromium sandbox:** the login browser runs with its own sandbox, never `--no-sandbox`. For that, [`compose/login/seccomp.json`](../compose/login/seccomp.json) is Docker's default seccomp profile ([moby/profiles v0.1.0](https://github.com/moby/profiles/blob/seccomp/v0.1.0/seccomp/default.json)) plus `clone`, `clone3`, `unshare`, `setns` and `chroot`, which Chromium needs to build its namespaces. The host must allow unprivileged user namespaces.

## NixOS

`services.warden.login` (`nix/login.nix`), containers and networks in `realm/login.yaml`.

```nix
services.warden.login = {
  enable = true;
  publicKey = { kty = "OKP"; crv = "X25519"; x = "…"; };          # public half from src/shared/new-keys.ts
  serverAddresses = [ "203.0.113.7" ];                             # public addresses of this server, closed to the login Chromium
  agentBrowsers.my-agent = "10.87.16.10";                          # creates the internal network warden-login-my-agent
  bitwarden = { enable = true; server = "https://vault.bitwarden.eu"; };   # without: encrypted file, then files.vaultKey
  files = { storeToken = …; loginToken = …; serviceToken = …; privateKey = …; };   # paths from sops
};
```

In `airlock.yaml`:

```yaml
providers:
  # The name must be browser-login, secret-store checks it (LOGIN_TOOL in realm/login.yaml)
  browser-login: { type: http, url: "http://browser-login:8080/mcp", request_timeout_ms: 600000, approval_receipt: { agent: browser-login, tools: [secrets/get], issued_for: [login] }, headers: { Authorization: "Bearer ${LOGIN_TOKEN}" } }
  secrets: { type: http, url: "http://secret-store:8080/mcp", headers: { Authorization: "Bearer ${STORE_TOKEN}" } }
tool_groups:
  browser-login: { match: "browser-login/*", levels: { read: { tools: [find] }, elevated: { tools: [login] } } }
agents:
  browser-login: { allow: [secrets/resolve, secrets/refresh, secrets/get] }
  my-agent: { services: [browser-login] }   # find and login ask
```

With `services.warden.render`, tokens are added from `files.hashes`. With a finished `airlock.yaml` (`airlockConfig`), add `token_sha256` and `inherit_default: false` to each agent yourself.

Keys: `src/shared/new-keys.ts` prints a new pair as JSON; the private half goes to sops unseen. With Bitwarden, run `sudo warden-bitwarden-setup` once in a terminal (procedure, storage and what must stay out of backups: `nix/login-bitwarden.nix`). `src/secret-store/vault-cli.ts` edits the file vault (`add < item.json`, `list`, `remove <name>`).

On the agent's side, its browser container also joins the network `warden-login-<agent>` with the address from above. Next to it runs `agent-relay` with the network namespace of that container, `PORT=9223`, `LISTEN` on the same address, `PORT_FILE` on `DevToolsActivePort` in the Chromium profile.

## Rules the setup must keep

- Both services accept only the gateway (one bearer token per service). The gateway sets `_meta.authenticatedAgentId`; that is why it can be trusted.
- In the gateway, `find` and `login` ask (the default). `find` may run by itself for an agent, by a rule or `allow`; `login` never. `issued_for: [login]` keeps the two apart: only `login` needs an approval of exactly this call and gets a receipt. Only the agent `browser-login` gets `secrets/get`. Without a receipt, the store refuses anyway.
- `browser-login` listens only in the network towards the gateway (`LISTEN`), not in the agents' networks.
- Agents must not reach the Chromium of `browser-login`.
- The gateway needs two changes from our Airlock fork, `fix/forward-cancel-upstream` and `patch/approval-receipt` ([list](../docs/patches.md)). Without the first, an approval request stays open after the agent hangs up; without the second, the store opens nothing.
- The recipients' public keys come from the store's configuration, never from a request.

## Limits

- `find` asks, unless you let an agent use it by itself. With an answer, an agent that has a browser of its own learns the name and website of a match, and whether a search term or address has exactly one entry; none and several both answer `entry_unavailable`, but a search without a match can take longer, because the store may sync first. So an agent that may use it without you can try out which names and host names are in the vault, also further addresses of an entry that `find` does not return. Usernames, notes and ids never decide the answer.
- Search works as in Bitwarden's CLI (`src/secret-store/backend.ts`, `find`): a URL with `http(s)://` follows the autofill rules (`bw list items --url`), also those set per entry such as "starts with" or a regular expression, anything else is a search term (`--search`), of which only hits count that have every word in their name or hostname, ignoring case and accents. An entry cannot be found by its username, notes or id. With several matches, an entry whose name is exactly the search term wins; otherwise `ambiguous_entry`. The pause after failed attempts counts per entry, not per search term.
- With Bitwarden, a name or address without a match makes the store sync, because the entry may be new. It does so at most once every 30 seconds: a new entry that `find` does not know yet is found when you ask again after that.
- The agent can do with the handed-over session whatever the account may do.
- `logged_in_unconfirmed`: the session was handed over, but the target page looks the same without it. The agent has to check itself.
- Handed over are cookies and local storage (Playwright's `storageState` format), both only for the entry's website and the page where the login ends. Local storage often holds refresh tokens that live longer than a cookie.
- Sessions in IndexedDB or session storage: `session_not_transferable`. Playwright writes IndexedDB only together with deleting all other logins in the agent's browser.
- Not automatic: forms in cross-origin iframes, captchas, codes by SMS or e-mail.
- After 3 attempts within 15 minutes that the site rejected (password, code or passkey), an entry pauses (in memory only). `logged_in_unconfirmed` and timeouts do not count.
- Passkeys with a real counter (counter > 0) are not used, because the counter would have to be written back.

## Testing

Node 22.18 or later runs TypeScript directly; there is no build step.

```bash
npm ci --ignore-scripts && npm run typecheck && npm test
```

Compose, end to end: `compose/e2e/login.sh` sets up with `./warden login`, lets an agent ask, denies once, approves once and checks that the agent's browser is logged in. It runs in a throwaway project with invented data and removes it again.

NixOS, end to end (Docker, internal networks only, no published port, random data in `e2e/data`), against the shipped `realm/login.yaml` and the Nix images:
`e2e/up.sh`, then `e2e/run-logins.sh` (single cases with `ONLY="simple totp"`), `PART=1 e2e/run-gate.sh`, `PART=2 e2e/run-gate.sh`, `e2e/run-find.sh`, `e2e/run-find-asks.sh`, `e2e/run-patience.sh`. With Bitwarden: `STORE=bitwarden e2e/up.sh`, then `e2e/run-bitwarden.sh` and `e2e/run-find.sh`. Clean up with `e2e/down.sh`.
`nix/login-firewall-test.nix` checks with the real NixOS firewall, in a network namespace of its own, that the networks do not reach the server.
These need the image `wl-airlock:test`: `docker build -t wl-airlock:test realm/airlock`.

Updating autologin-mcp: raise the version in `package.json`, compare the types in `autologin-mcp.d.ts`, run all tests. Updating Bitwarden's CLI: the version in `bitwarden/package.json` (and in nixpkgs for NixOS), then `npm install --package-lock-only --ignore-scripts` there.
