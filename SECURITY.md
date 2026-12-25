# Security

## Reporting a vulnerability

Please do not open a public issue. Use **Report a vulnerability** under the repository's *Security* tab (GitHub private vulnerability reporting). Include the version, the setup (Compose or NixOS) and the steps. This is a spare-time project by one person: expect a first answer within a week, not within hours. Only the latest release gets fixes.

Problems in Airlock itself, without our patches, belong to [Airlock](https://github.com/airlock-dev/airlock).

## How far you can trust it

- One maintainer, in daily use on one server. **No external audit.**
- Large parts of the code were written with AI assistance and reviewed with it. Airlock's approval path was read, not formally verified.
- The compose setup is new. An automated test plays through it; nobody has run it for months yet.
- The login modules are new: tested with invented data and one real login on the author's server. Under Docker Compose they are kept apart by internal Docker networks; services on the host that listen on all addresses stay reachable from those containers, as with any Docker setup. The NixOS module also blocks that with the host firewall, and does not build when that firewall is off.

## Threat model

We assume that an **agent can be taken over**, for example by instructions hidden in a web page or a mail. It has a valid token and tries to do more than it should. We trust the host, you, your devices and the MCP servers that you connect.

### What it is meant to prevent

| Attempt | What stands in the way |
|---|---|
| Agent calls a tool it does not have | An agent gets only the services listed for it; tools in no level are refused, and the server's own names do not work |
| Agent approves its own request | The approval interface listens on 127.0.0.1 only and needs a secret the agent does not have |
| Agent poses as another agent | Own token per agent, only the hash is stored |
| Someone else approves | Only registered passkeys with user verification; new ones need a one-time code from the server or an existing passkey |
| You approve something other than what you saw | The passkey signs a hash of client, tool, arguments, expiry and choice; the app compares again before passing it on |
| An old approval is replayed | Challenges work once and expire |
| A server's answer takes over the app | Agent text is only ever shown as text, never as HTML |
| A push reveals something | It only says that something is waiting |

### What it does not prevent

| Case | Why |
|---|---|
| **Root on the host**, or anyone who can use Docker there | They can read secrets, approve calls and change the log |
| **A way around the gate** | An agent with a shell, its own API key or a direct connection to the MCP server does not need it. Remove those routes. |
| **What an allowed tool does** | `allow` on a tool such as "run shell command" allows everything. Rules look at client, tool and session, not at the meaning of arguments. |
| **An approved call that does harm** | You see the arguments, but you decide. Tapping through out of habit defeats the purpose; use rules for harmless calls so that the rest stays noticeable. |
| **Data leaving through allowed tools** | Reading mail and calling a web service may each be harmless and together a leak. The gate does not follow data. |
| **A claimed session** | Session names come from the agent. Anyone with the same token can use the same name and the rules made for it. |
| **An open browser session** (login modules) | Once signed in, the agent can do whatever that account can. The gate does not see what happens in the browser. |
| **A malicious MCP server** | It sees the arguments and can do something else than its tool says |
| **An unlocked, signed-in device** | It can deny, revoke, sign devices out and read the log without a passkey. Approving, and adding or removing a passkey, still need one. |
| **An agent that controls the browser you approve in** | It cannot use your finger, but it can change what you see before you use it. Approve on a device that no agent controls. |

### Known weaknesses

- An approved call can be sent twice if the MCP server's error contains text such as "session not found" ([Airlock #217](https://github.com/airlock-dev/airlock/issues/217)). "Once" means one approval, not a guarantee of exactly one execution.
- If several connections share one client name and name no session, Airlock cannot tell their calls apart. A cancelled call may then keep waiting for you, or in rare cases another call of the same client is withdrawn. Nothing runs without your approval.
- If you set `forward_meta: true` for a server, it gets `_meta` fields from the agent that are not shown to you ([Airlock #215](https://github.com/airlock-dev/airlock/issues/215)). Off by default.
- Airlock's dependencies had open `npm audit` findings when we reviewed the version we use. We rate them as not reachable here, without proof.
- In the compose setup, the gateway and the app can reach the internet. The NixOS module blocks that.
- The audit log contains arguments in clear text.

## Recommended setup

- Reachable only through a private network such as Tailscale
- One client and one token per agent
- give an agent only the services it needs, and `allow` only for reading
- Two independent passkeys
- Nothing else of importance on the same host
