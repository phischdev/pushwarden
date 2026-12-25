# Architecture

PushWarden is a set of small parts with one job each. Every part can be replaced as long as it keeps its interface.

```mermaid
flowchart TB
  agent["Agent<br/>(MCP client)"]
  you(("You"))
  subgraph host [Your server]
    subgraph net ["shared network namespace"]
      gw["<b>gateway</b> :4111<br/>Airlock + patches"]
      mgmt["management API<br/>127.0.0.1:4113"]
      app["<b>app</b> :8798<br/>Go, one static binary"]
    end
    cfg[("config<br/>generated")]
    log[("audit log, rules<br/>SQLite")]
    keys[("passkeys, devices<br/>SQLite")]
    setup["<b>setup</b><br/>runs on ./warden apply"]
  end
  mcp["Your MCP servers"]
  push["Push services<br/>Apple, Google, Mozilla"]

  agent -- "HTTPS, bearer token" --> gw
  gw --- mgmt
  app -- "management secret" --> mgmt
  gw --> log
  app --> keys
  setup -- "airlock.yaml + warden.yaml" --> cfg --> gw
  gw -- "after the decision" --> mcp
  app -- "something is waiting" --> push --> you
  you -- "HTTPS, passkey" --> app
```

## Who knows what

| Part | Knows | Does not know |
|---|---|---|
| gateway | hashes of agent tokens, credentials for MCP servers, all arguments and results | your passkeys (public keys are in the app) |
| app | public keys of your passkeys, push subscriptions, the management secret | agent tokens, credentials for MCP servers |
| agent | its own token | the management secret, credentials for MCP servers |
| push services | that something is waiting, and for which device | tool, arguments, agent |

## One call, step by step

1. The agent calls `github_elevated_merge-pull-request` with its token.
2. The gateway looks up the agent, its service and the tool's level, then blocks, then approvals. Nothing matches, so it holds the connection open.
3. The app polls the management API every two seconds, sees the request and sends a push.
4. You open it and see client, session, tool, reason and arguments. The reason and the session come from the agent and are shown as claims.
5. You choose **Approve once**. The app creates a challenge that contains a hash of the request ID, client, tool, arguments, expiry and your choice. Your passkey signs exactly that.
6. Before it passes the decision on, the app compares the request with the gateway once more. If anything changed, it refuses.
7. The gateway calls GitHub and returns the result to the agent, marked as untrusted content.

If the app is down, nothing new is approved. Existing rules and tools on `allow` keep working, because the gateway holds them.

## One configuration, two ways to run it

| | Docker Compose | NixOS |
|---|---|---|
| You edit | `compose/airlock.yaml` and `compose/warden.yaml` | the same content as options, or a finished `airlock.yaml` |
| Combined by | `warden render` (in the app binary) | `warden render`, or nothing if you bring the finished file |
| Checked by | `airlock config check --strict` | the same, while building the system |
| Outgoing traffic | not restricted | gateway and app have no internet; pushes leave through a proxy with a fixed list of hosts |

The NixOS module is how the author runs PushWarden.

## Logins (experimental)

Two more modules let an agent use a website without ever seeing the password. They run behind the gateway like any other MCP server, so the same rules and approvals apply.

```mermaid
sequenceDiagram
  participant A as Agent
  participant G as Gateway
  participant B as browser-login
  participant S as secret-store
  participant Y as You
  A->>G: login("github")
  G->>B: login, on behalf of Agent
  B->>G: secrets/get("github")
  G->>Y: approve?
  Y-->>G: passkey
  G->>S: get
  S-->>B: entry, encrypted for browser-login
  B->>B: signs in with its own browser
  B-->>A: session cookies and a fixed status word
```

They are off by default, tested with invented data and one real login so far. Turn them on with `./warden login init` and `./warden login on` (Docker Compose) or `services.warden.login` (NixOS). Details: [login/README.md](../login/README.md).
