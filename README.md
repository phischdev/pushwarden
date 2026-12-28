# PushWarden

**Your agents ask. You approve with your fingerprint.**

PushWarden is a self-hosted gate between AI agents and their MCP tools. Harmless calls run, dangerous ones wait until you approve them on your phone or laptop with a passkey, and everything is logged. You decide per agent and tool what runs by itself, what asks and what is blocked.

The app on your phone, the command, the config file, environment variables and images use the short name Warden (`warden`).

It is a small stack, not a new engine: [Airlock](https://github.com/airlock-dev/airlock) decides and executes, a web app puts you in the loop, and optional modules add logins without showing a password to the agent.

<p>
  <img src="site/img/request.png" width="260" alt="A waiting call: claude-code wants to merge a pull request, with arguments and the buttons Deny and Approve once">
  <img src="site/img/log.png" width="260" alt="The log: which client called which tool, and whether a rule or a person decided">
  <img src="site/img/rules.png" width="260" alt="Active rules with time limits, and a button to revoke them">
</p>

<sub>Screenshots with invented data.</sub>

## How it fits together

<p align="center"><img src="site/img/overview.svg" width="900" alt="Agents such as Claude Code, Codex and Hermes Agent connect to PushWarden, each with its own token. Inside, Airlock holds calls that need approval and the Warden app asks you on your phone or Mac; your decision goes back to Airlock. Only allowed or approved calls reach your MCP providers, such as MCPJungle or GitHub. A secret-store module hands out one secret from Bitwarden or another vault per approval. Rules auto-approve, ask or block; you approve on your phone or Mac with Face ID, Touch ID or your fingerprint."></p>

1. An agent calls a tool through PushWarden with its own token. It sees only the tools you gave it.
2. Airlock runs what is allowed, blocks what is forbidden and holds the rest.
3. Warden sends a push to your phone or Mac. You see who wants what, with all arguments, and decide with your passkey.
4. Only then does the call reach the MCP server. Everything lands in the audit log.

| Interface | Between | Protocol and authentication |
|---|---|---|
| Agent endpoint | agent → Airlock | MCP (streamable HTTP) at `/agents/<agent>/mcp`, one bearer token per agent; Airlock keeps only its SHA-256 |
| Local API | Warden ↔ Airlock | Airlock's management API on `127.0.0.1:4113`, reachable only inside the shared network namespace, management secret; `/hitl/*`, `/admin/tools`, `/admin/policy`, `/audit` |
| Push | Warden → push service → your device | Web Push with VAPID; the message says that something is waiting, not what |
| Web app | you ↔ Warden | HTTPS, passkey (WebAuthn); your passkey signs a hash of exactly this request and your choice |
| Upstream | Airlock → MCP servers | MCP (streamable HTTP); credentials come from `secrets.env` and never reach the agent |
| Configuration | `airlock.yaml` + `warden.yaml` → Airlock | `./warden apply` combines both, Airlock checks the result first, the gateway can only read it |

Warden stores nothing that belongs to Airlock: rules, grants and the audit log live in Airlock, Warden keeps only passkeys, sessions and push devices. If Warden is down, nothing new is approved, and what is already allowed keeps running.

| Module | What it does | Built on | State |
|---|---|---|---|
| **Gateway** | knows each agent by its token, applies rules, holds calls, writes the audit log, calls the MCP server | [Airlock](https://github.com/airlock-dev/airlock) plus [our patches](docs/patches.md) | in daily use by the author |
| **App** | shows requests with their arguments, sends pushes, checks your passkey, manages rules | Go, [go-webauthn](https://github.com/go-webauthn/webauthn), [webpush-go](https://github.com/SherClockHolmes/webpush-go) | in daily use by the author |
| **Config** | adds tokens and the fixed safety settings to your `airlock.yaml` | this repository | new, tested end to end |
| **secret-store** | hands out one vault entry at a time, encrypted for `browser-login` only | this repository | experimental, one real login so far |
| **browser-login** | signs in with its own browser and gives the agent the session, never the password | [autologin-mcp](https://github.com/olgaysezgin/autologin-mcp) | experimental, one real login so far |

**Logins (experimental):** an agent asks to sign in to a website, you approve that one login, and `browser-login` signs in with its own browser. The password comes from Bitwarden or an encrypted file and never reaches the agent; the agent gets only the session. Off by default; tested with invented data and one real login so far: [login/README.md](login/README.md).

Any number of MCP servers over HTTP can be connected, including an aggregator such as [MCPJungle](https://github.com/mcpjungle/MCPJungle). Servers that only offer OAuth are [not tested yet](docs/configuration.md#providers). More detail: [architecture](docs/architecture.md).

## Rules: what runs by itself

You should not have to approve the same harmless call twenty times. Tools are sorted into services and levels, for example GitHub › read. On each part of that tree you decide for each agent:

| | What happens |
|---|---|
| **auto-approve** | runs at once, you find it in the log |
| **ask** | waits until you decide on your phone or Mac; this is the default |
| **block** | is refused without disturbing you; a block always wins |

The configuration sets the start. From a waiting request you can turn your answer into a rule: for everyone, one agent or this session (for logins also a group), for exactly these arguments, one tool, a level or a whole service, for 15 minutes or always. Every rule is confirmed with your passkey and can be revoked. A tool that nobody has sorted yet is refused. See [rules](docs/rules.md).

## Quickstart

You need Docker with Compose 2.30 or later and about 5 GB of disk while building. The first build took 4.5 minutes on our server.

Passkeys need a secure origin. On one machine, `localhost` is enough: set `domain: localhost` and `https: none`, and the app is at `http://localhost:8798`. To approve from your phone, use a host name with HTTPS; [installation](docs/installation.md) shows two ways, with Tailscale or with a domain of your own.

```bash
cd compose
cp airlock.example.yaml airlock.yaml    # servers, services, agents; starts with a harmless demo
cp warden.example.yaml warden.yaml      # set domain and https (localhost + none on one machine)
./warden token claude-code              # prints the token once
./warden apply                          # builds and starts everything
./warden passkey                        # one-time code for your first passkey
```

Open `https://<your domain>` (or `http://localhost:8798`), choose **Create a passkey on this device** and enter the code. Then connect an agent ([Claude Code, Codex, others](docs/clients.md)) and ask it to call `demo_elevated_ask-echo`. The call waits for you.

On NixOS, use the [module](docs/nixos.md).

## First run with your agent

Let your coding agent do the setup: open this repository in Claude Code or Codex and say "set up PushWarden for me, follow AGENTS.md". It asks which servers you use, lists their tools, proposes levels for you to confirm, and writes both configuration files. Secrets and tokens stay with you. Ready-made setups for one machine, a server and MCPJungle are in [examples/](examples).

## Configuration

Servers, tools and agents are in `airlock.yaml`, in [Airlock's own format](https://github.com/airlock-dev/airlock/blob/main/docs/reference/config.md) plus services and levels from our patches. We pass it through and fix only a few safety settings:

```yaml
providers:
  github:
    type: http
    url: https://api.githubcopilot.com/mcp/
    headers: { Authorization: "Bearer ${GITHUB_TOKEN}" }

tool_groups:
  github:
    match: "github/*"
    levels:
      read: { tools: [get_me, "list_*"] }
      elevated: { tools: [create_issue, merge_pull_request] }

agents:
  claude-code:
    services: [github]         # all it gets
    allow: [github:read]       # runs without asking; everything else waits for you
```

The agent sees `github_read_get-me`, `github_elevated_create-issue` and so on. `warden.yaml` holds only the domain, HTTPS and how long a call waits. `./warden apply` combines both files, and Airlock checks the result before it is used. See [configuration](docs/configuration.md).

## What it does not do

- It only sees calls that go through it. An agent with a shell, its own credentials or a second route to the same service can bypass it.
- It does not judge whether a call is a good idea. You do, based on the arguments it shows.
- It does not protect against someone with root on the host.

There has been no external security audit. Read [SECURITY.md](SECURITY.md) before you rely on it.

## Changes to Airlock

The gateway is [our fork of Airlock](https://github.com/phischdev/airlock): Airlock's `main` plus our changes, one branch each. [docs/patches.md](docs/patches.md) lists each one, why it exists and what we reported upstream.

## Documentation

[Installation](docs/installation.md) · [Configuration](docs/configuration.md) · [Clients](docs/clients.md) · [Rules](docs/rules.md) · [Operations: update, backup, troubleshooting](docs/operations.md) · [NixOS](docs/nixos.md) · [Architecture](docs/architecture.md) · [Patches](docs/patches.md) · [Security](SECURITY.md)

## Roadmap

Planned, not built: a tested OAuth sign-in to MCP servers, a rule editor across several agents, rules per vault entry, a quickstart with the published images.

## License

MIT, see [LICENSE](LICENSE). Airlock is MIT licensed as well; its license text is in [`realm/airlock/LICENSE`](realm/airlock/LICENSE).

Not affiliated with Airlock, Bitwarden or any of the products named here.
