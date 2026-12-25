# Configuration

Two files in `compose/`:

| File | What is in it |
|---|---|
| `airlock.yaml` | your MCP servers, their tools sorted into services and levels, and your agents. [Airlock's own format](https://github.com/airlock-dev/airlock/blob/main/docs/reference/config.md), passed through unchanged; `tool_groups` and `services` come from [our patches](patches.md). |
| `warden.yaml` | three settings of PushWarden: `domain`, `https`, `approval_timeout` |

After each change:

```bash
./warden apply
```

`apply` combines both files, has Airlock check the result and restarts the gateway only if something changed. A restart cancels calls that are waiting for you; rules and the log stay.

## airlock.yaml

```yaml
providers:                       # where tools come from
  github:
    type: http
    url: https://api.githubcopilot.com/mcp/
    headers: { Authorization: "Bearer ${GITHUB_TOKEN}" }

tool_groups:                     # services and their levels
  github:
    match: "github/*"
    levels:
      read: { tools: [get_me, "list_*"] }
      write: { tools: [create_branch] }
      elevated: { tools: [merge_pull_request, delete_branch] }

agents:                          # who gets which service
  claude-code:
    services: [github]
    allow: [github:read]
    deny: [github/delete_branch]
    groups: [coding]
```

### Providers

- **Address:** for a server on the same machine use `http://host.docker.internal:<port>/mcp`; it must listen on an address that Docker can reach, not only on 127.0.0.1. A server in another compose project can join the network `warden_edge`.
- **Secrets:** write `${NAME}` in `airlock.yaml` and `NAME=value` into `compose/secrets.env`. `apply` warns about headers that look like a secret in plain text.
- **OAuth:** Airlock can sign in to MCP servers with OAuth, and its settings are passed through. We have not tested a sign-in with this Compose setup yet: the browser callback needs a route to the gateway that we do not ship. Until then use a server that takes a token, or let an aggregator handle the login.
- **stdio:** Airlock can start stdio servers itself. We advise against it here: the program would run inside the gateway, next to the credentials of all other servers. Put an aggregator such as [MCPJungle](https://github.com/mcpjungle/MCPJungle) in front instead ([example](../examples/mcpjungle)).

### Services and levels

A service is a set of tools that belong together: everything that starts with `match`, a provider and an optional prefix ending in `*`. Usually that is one server. Behind an aggregator, a prefix such as `jungle/github__*` cuts one service out of many. A service may list several prefixes; two services may not overlap.

Levels sort the tools inside a service. `./warden tools github` prints a draft: only tools the server itself calls read-only go under `read`, everything else under `elevated`. The server may be wrong, so read the list.

- **Names are free.** `read` is displayed as reading and `elevated` as destructive, every other level as writing. We put into `elevated` what is hard to undo or visible to others: send, delete, share, install.
- **`*` is allowed** in tool names, for example `"list_*"`.
- **A tool in no level is refused**, also when the server adds it later and even if you allow the whole service. The app shows it as unsorted.
- **Without `levels`**, Airlock takes them from the server's own hints: `read`, `write`, `destructive`. Then the server decides, not you.
- **`includes`** lets an allow on one level open others too: `elevated: { tools: [...], includes: [read] }`. Blocks never follow it.

The agent sees each tool as `service_level_tool`, for example `github_elevated_merge-pull-request` (underscores in the tool name become hyphens). The server's own names do not work for it.

### Agents

| Key | Meaning |
|---|---|
| `services` | the services this agent gets, always whole. It sees all their tools, also blocked and unsorted ones; everything else does not exist for it. |
| `allow` | runs without asking |
| `deny` | never runs, a block always wins |
| `ask` | waits for you. Only needed to make an exception from an `allow`; asking is the default. |
| `groups` | lets one rule in the app cover several agents |

Entries are a service (`github`), a level (`github:read`) or one tool with the server's name (`github/delete_branch`). For `allow` and `ask` the closest entry decides; among blocks any match is enough. Mistakes stop `apply`.

Give every agent its own token: `./warden token <agent>`. Running it again replaces the token. Only its hash is stored, and tokens do not go into `airlock.yaml`. Agents that share a token cannot be told apart.

An agent without `services` follows Airlock's own patterns and profiles instead. That works, but services and levels do not apply to it.

### What you cannot change

A few settings are fixed, because the approval depends on them: the management API stays on 127.0.0.1, every agent needs a token, only the app decides, and no argument is hidden from you. If `airlock.yaml` says otherwise, `apply` stops and names the key.

Two of Airlock's defaults are the other way round here. You can switch them back per entry:

- `forward_meta` (provider): `_meta` that an agent adds to a call is not part of what you approve, so it stays out. Set it to `true` for a server that needs it.
- `inherit_env` (`clis`): a command line tool does not get the gateway's environment, which holds your secrets. Give it what it needs with `env`.

## warden.yaml

| Key | Meaning | Default |
|---|---|---|
| `domain` | host name of the app. Passkeys are bound to it. | required |
| `https` | `caddy` (bundled) or `none` (your own proxy, or `localhost`) | `none` |
| `approval_timeout` | how long a call waits before it is denied, 10s to 24h | `30m` |

## Configuration and rules

The files set what an agent has and what happens by default. Rules you make in the app add to that: they let something run or block it, for a while or for good. A rule never gives an agent a service that the file does not. See [rules](rules.md).
