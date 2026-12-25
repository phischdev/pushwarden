# Setting up PushWarden with a coding agent

This file is for an AI coding agent (Claude Code, Codex, …) that helps a person set up PushWarden. A person can follow it too.

## Rules for the agent

- Ask before you run anything that starts containers, opens ports or changes files outside `compose/`.
- Secrets never go into `airlock.yaml` or `warden.yaml`, never into the chat and never into a commit. They go into `compose/secrets.env`, which the person fills in. Do not read or print that file.
- `./warden token <agent>` prints a token once. Let the person copy it into their client; do not store it anywhere else.
- When unsure whether a tool is harmless, put it one level higher. `elevated` costs a tap on the phone; a wrong `read` can cost data.

## Steps

1. **Pick the setup.** Ask: one machine or a server with a domain? MCP servers already reachable over HTTP, or should [MCPJungle](https://github.com/mcpjungle/MCPJungle) sit in front? Copy the matching files from [`examples/`](examples) into `compose/`: `airlock.yaml` holds servers, services and agents, `warden.yaml` only domain, HTTPS and timeout.
2. **Start with the demo server.** `cd compose && ./warden apply`. Fix what the error message names; it says which key is wrong.
3. **Add the person's servers** under `providers:` in `airlock.yaml`. This is Airlock's own format; its [reference](https://github.com/airlock-dev/airlock/blob/main/docs/reference/config.md) applies unchanged. Headers that carry secrets use `${NAME}` and the value goes into `secrets.env`.
4. **List the tools:** `./warden tools <server>`. It prints a draft for `tool_groups` in `airlock.yaml`. Sort every tool into a level; a tool in no level is refused:
   - `read`: only reads, changes nothing anywhere.
   - `write`: changes something that is easy to undo or only visible to the person.
   - `elevated`: hard to undo, or visible to others: sending, deleting, merging, sharing, paying, changing permissions.
   Use the tool's description and, if present, its MCP annotations (`readOnlyHint`, `destructiveHint`). Show the person the list and let them correct it before you write it.
5. **Describe the agents** under `agents:`, one entry per agent that will connect. A good start: `services: [<service>]`, `allow: [<service>:read]`. Everything else asks by default. Use `deny` for levels an unattended agent must never use. Do not write tokens into the file.
6. **Apply and connect.** `./warden apply`, then `./warden token <agent>` for each agent, then `./warden passkey` and create the first passkey in the app. Show the person how to add the endpoint (`/agents/<agent>/mcp`, header `Authorization: Bearer <token>`) to their client; see [docs/clients.md](docs/clients.md).
7. **Check.** Let the client call a `read` tool (runs), then an `elevated` one (waits for approval in the app).

Logins for websites are a separate, experimental module. Set them up only when the person asks for it, following [login/README.md](login/README.md); the person runs `./warden login bitwarden` themselves, because it asks for their password.

Reference: [docs/configuration.md](docs/configuration.md).
