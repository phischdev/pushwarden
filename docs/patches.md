# Our changes to Airlock

The gateway is [Airlock](https://github.com/airlock-dev/airlock) at commit [`e2057ba`](https://github.com/airlock-dev/airlock/commit/e2057ba4899613c609e7047a2dbe4d11fafbf809) (release `airlock-bot-v0.4.1`) plus nineteen patches. They are plain files in [`realm/airlock`](../realm/airlock), applied in the order below while the image is built; the file [`series`](../realm/airlock/series) sets that order for Docker and Nix. Airlock does the hard part; these patches add what a person with a phone needs.

**State of 25 December 2026:** five issues reported and nine pull requests opened upstream, none merged yet. The pull requests are cleaned-up versions for Airlock's current `main`; PushWarden still builds from the patch files here.

## Patches

| # | Patch | What changes | Why | Upstream |
|---|---|---|---|---|
| 1 | `session-in-request` | The session named by the agent is part of the approval request and the webhook | You see which conversation is asking | [PR #230](https://github.com/airlock-dev/airlock/pull/230) |
| 2 | `grant-this-call` | The API can approve *exactly this call* (same tool, same arguments) for a while | Airlock knows this scope internally but does not offer it | [PR #224](https://github.com/airlock-dev/airlock/pull/224), issue [#222](https://github.com/airlock-dev/airlock/issues/222) |
| 3 | `deny-grants` | Grants can also say no, for a time or for good | Without it, a refused agent asks again and again | planned, to be discussed first |
| 4 | `policy-view` | `GET /admin/policy` returns the loaded rules per agent and tool | The app shows what really applies and keeps no copy | [PR #231](https://github.com/airlock-dev/airlock/pull/231) |
| 5 | `audit-pages` | `GET /audit` with paging and lookup by call | The log stays fast when it gets long | [PR #229](https://github.com/airlock-dev/airlock/pull/229) |
| 6 | `list-rules` | One rule can cover several agents, groups and levels; a block always wins; the audit log names the rule | One decision, one rule, and you can see why a call ran | large; only in parts |
| 7 | `forward-cancel` | If the agent hangs up, the MCP server behind is told | Otherwise an abandoned request stays open | [PR #228](https://github.com/airlock-dev/airlock/pull/228) |
| 8 | `stable-session` | The internal session ID can be derived from a key of its own (`server.session_id_key`) | Rules for a session survive a restart and a new management secret. Warden creates the key | [PR #232](https://github.com/airlock-dev/airlock/pull/232) |
| 9 | `approval-receipt` | An approved call carries a one-time receipt; the provider redeems it for one follow-up call. Only an approval of exactly this call counts there | You approve a login once, and the password is released for that login only | specific to the login modules |
| 10–14 | `tool-groups-config`, `-resolve`, `-decide`, `-names`, `-grants` | `tool_groups` and `agents.*.services`: tools sorted into services and levels, one name per tool that shows both, rules on any part of that tree | You decide about "reading on GitHub", not about forty single tools | large, to be discussed first |
| 15 | `call-chain` | A call that another call set off is linked to it in the log and on the request (`traceparent`) | You see that a password was fetched because of the login you approved | planned |
| 16 | `gate-unknown-result` | Only an explicit approval lets a call run | A cancelled or unknown result must never count as yes | [PR #227](https://github.com/airlock-dev/airlock/pull/227) |
| 17 | `forward-meta` | `forward_meta: false` keeps the agent's `_meta` from a server | You approve what the server gets; Warden switches it off everywhere | [PR #226](https://github.com/airlock-dev/airlock/pull/226) |
| 18 | `cli-env` | `inherit_env: false` keeps the gateway's environment from CLI tools | It holds your secrets; Warden switches it off everywhere | [PR #225](https://github.com/airlock-dev/airlock/pull/225) |
| 19 | `legacy-cancel` | A client on MCP 2025-11-25 that cancels a waiting call takes its request back | Without it, the request stayed on your phone, and approving it late still ran the call. Only a call that fits without doubt is withdrawn, see [SECURITY.md](../SECURITY.md) | planned |

Patches 8 to 19 are new. Up to 15 they run on the author's server; a login to one real website has worked with them. An earlier patch, `no-reason-waits`, was dropped on 20 December 2026: Airlock asks for a reason on purpose, and agents retry with one.

**Limits of `legacy-cancel`:** it matches a cancellation by client, session (the `X-Airlock-Session-Id` header or `?session=`, not the `_meta` of a single call) and request ID. Give each connection a session of its own if several share one client; otherwise equal request IDs cannot be told apart. A cancellation that arrives before its call is registered is lost, and a call that already reached the MCP server is left alone.

Each comes with its own tests in the patch; `nix flake check` applies all patches and runs these tests.

## Reported issues

Found while reading the approval path before using it.

| Issue | What it is about | Our setup | Fix |
|---|---|---|---|
| [#214](https://github.com/airlock-dev/airlock/issues/214) | CLI tools inherit the gateway's environment, including secrets | patch 18, off by default | [PR #225](https://github.com/airlock-dev/airlock/pull/225) |
| [#215](https://github.com/airlock-dev/airlock/issues/215) | `_meta` from the agent reaches the provider but not the approver | patch 17, off by default | [PR #226](https://github.com/airlock-dev/airlock/pull/226) |
| [#216](https://github.com/airlock-dev/airlock/issues/216) | The approval gate continues to execution on unknown results | patch 16 | [PR #227](https://github.com/airlock-dev/airlock/pull/227) |
| [#217](https://github.com/airlock-dev/airlock/issues/217) | An approved call can run twice if the upstream error contains "session not found" | open; see [SECURITY.md](../SECURITY.md) | – |
| [#222](https://github.com/airlock-dev/airlock/issues/222) | Approving exactly the same call | patch 2 | [PR #224](https://github.com/airlock-dev/airlock/pull/224) |

## How we want to keep this small

- Small, general fixes go upstream first. Each one that lands is a patch we delete.
- [phischdev/airlock](https://github.com/phischdev/airlock) only holds the branches for these pull requests, it is not a product of its own. A new Airlock version means: change the commit, rebase the patches, run the tests ([operations](operations.md)).
- Airlock's license text stays next to the patches: [`realm/airlock/LICENSE`](../realm/airlock/LICENSE).
