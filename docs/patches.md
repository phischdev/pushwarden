# Our changes to Airlock

The gateway is a fork of [Airlock](https://github.com/airlock-dev/airlock): [phischdev/airlock](https://github.com/phischdev/airlock) follows Airlock's `main` and adds our changes, one branch each. PushWarden builds from the branch [`pushwarden`](https://github.com/phischdev/airlock/tree/pushwarden), which contains them all. Airlock does the hard part; these changes add what a person with a phone needs.

- **Base:** Airlock [`65b2639`](https://github.com/airlock-dev/airlock/commit/65b2639af8fa5bb0017c264814f63d0b410a0540) (`main`, after release `airlock-bot-v0.4.1`).
- **What we build:** the commit in [`realm/airlock/Dockerfile`](../realm/airlock/Dockerfile). Docker, Nix and CI all take it from there. To see everything we changed: `git diff 65b2639 pushwarden` in the fork.
- **Pull requests:** nine changes are pull requests to Airlock, and `pushwarden` merges exactly those branches. The others are a stack on top, one commit and one branch (`patch/…`) each.

**State of 28 December 2026:** five issues reported and nine pull requests opened upstream, none merged yet.

## Changes

| # | Branch | What changes | Why | Upstream |
|---|---|---|---|---|
| 1 | `feat/grant-call-scope` | The API can approve *exactly this call* (same tool, same arguments) for a while | Airlock knows this scope internally but does not offer it | [PR #224](https://github.com/airlock-dev/airlock/pull/224), issue [#222](https://github.com/airlock-dev/airlock/issues/222) |
| 2 | `fix/cli-env` | `inherit_env: false` keeps the gateway's environment from CLI tools | It holds your secrets; Warden switches it off everywhere | [PR #225](https://github.com/airlock-dev/airlock/pull/225) |
| 3 | `feat/forward-meta-option` | `forward_meta: false` keeps the agent's `_meta` from a server | You approve what the server gets; Warden switches it off everywhere | [PR #226](https://github.com/airlock-dev/airlock/pull/226) |
| 4 | `fix/gate-unknown-result` | Only an explicit approval lets a call run | A cancelled or unknown result must never count as yes | [PR #227](https://github.com/airlock-dev/airlock/pull/227) |
| 5 | `fix/forward-cancel-upstream` | If the agent hangs up, the MCP server behind is told | Otherwise an abandoned request stays open | [PR #228](https://github.com/airlock-dev/airlock/pull/228) |
| 6 | `feat/audit-paging` | `GET /audit` with paging and lookup by call | The log stays fast when it gets long | [PR #229](https://github.com/airlock-dev/airlock/pull/229) |
| 7 | `feat/session-label` | The session named by the agent is part of the approval request and the webhook | You see which conversation is asking | [PR #230](https://github.com/airlock-dev/airlock/pull/230) |
| 8 | `feat/policy-view` | `GET /admin/policy` returns the loaded rules per agent and tool | The app shows what really applies and keeps no copy | [PR #231](https://github.com/airlock-dev/airlock/pull/231) |
| 9 | `feat/stable-session-ids` | The internal session ID can be derived from a key of its own (`server.session_id_key`) | Rules for a session survive a restart and a new management secret. Warden creates the key | [PR #232](https://github.com/airlock-dev/airlock/pull/232) |
| 10 | `patch/integration` | Only a test: what changes 3 and 5 do together | Each pull request is tested alone | goes away with them |
| 11 | `patch/deny-grants` | Grants can also say no, for a time or for good. An Airlock without this change does not read them as an approval | Without it, a refused agent asks again and again | planned, to be discussed first |
| 12 | `patch/list-rules` | One rule can cover several agents, groups and levels; a block always wins; the audit log names the rule | One decision, one rule, and you can see why a call ran | large; only in parts |
| 13 | `patch/approval-receipt` | An approved call carries a one-time receipt; the provider redeems it for one follow-up call. Only an approval of exactly this call counts there. `issued_for` limits both to the tools it names ([how](https://github.com/phischdev/airlock/blob/pushwarden/docs/reference/config.md#providers-that-call-back-approval_receipt)) | You approve a login once, and the password is released for that login only | specific to the login modules |
| 14–18 | `patch/tool-groups-config`, `-resolve`, `-decide`, `-names`, `-grants` | `tool_groups` and `agents.*.services`: tools sorted into services and levels, one name per tool that shows both, rules on any part of that tree. Airlock's compact mode (`/mcp/compact`) uses the same names and rules | You decide about "reading on GitHub", not about forty single tools | large, to be discussed first |
| 19 | `patch/call-chain` | A call that another call set off is linked to it in the log and on the request (`traceparent`) | You see that a password was fetched because of the login you approved | planned |
| 20 | `patch/legacy-cancel` | A client on MCP 2025-11-25 that cancels a waiting call takes its request back | Without it, the request stayed on your phone, and approving it late still ran the call. Only a call that fits without doubt is withdrawn, see [SECURITY.md](../SECURITY.md) | planned |
| 21 | `patch/event-blocks` | Blocks and the pause also cover MCP event subscriptions, polls and streams, and end the open streams they cover | A block means everything it names | with change 11 |

An earlier change, `no-reason-waits`, was dropped on 20 December 2026: Airlock asks for a reason on purpose, and agents retry with one.

**Limits of `legacy-cancel`:** it matches a cancellation by client, session (the `X-Airlock-Session-Id` header or `?session=`, not the `_meta` of a single call) and request ID. Give each connection a session of its own if several share one client; otherwise equal request IDs cannot be told apart. A cancellation that arrives before its call is registered is lost, and a call that already reached the MCP server is left alone.

Each branch brings its own tests. `nix flake check` runs every test file that differs from Airlock's `main`. How to change a branch or move to a new Airlock is in [operations.md](operations.md#the-airlock-fork-maintainers).

### Why the base is a commit on `main`, not a release

The pull requests have to start at Airlock's current `main`. Building from the older release meant a second version of all nine for that release, and the two had drifted apart: `forward-cancel` passed the abort signal in a different way, and `policy-view` answered in a different format. With the same commit below both there is one version. The price is six commits from `main` that are in no `airlock-bot` release yet, among them the compact mode and `review_result`. Compact mode respects tool groups (a test in `patch/tool-groups-names` covers it). `review_result` is off unless you set it for a tool; then the app shows that a result is held back and can only deny it, because Airlock accepts that approval only where the result was shown.

## Reported issues

Found while reading the approval path before using it.

| Issue | What it is about | Our setup | Fix |
|---|---|---|---|
| [#214](https://github.com/airlock-dev/airlock/issues/214) | CLI tools inherit the gateway's environment, including secrets | change 2, off by default | [PR #225](https://github.com/airlock-dev/airlock/pull/225) |
| [#215](https://github.com/airlock-dev/airlock/issues/215) | `_meta` from the agent reaches the provider but not the approver | change 3, off by default | [PR #226](https://github.com/airlock-dev/airlock/pull/226) |
| [#216](https://github.com/airlock-dev/airlock/issues/216) | The approval gate continues to execution on unknown results | change 4 | [PR #227](https://github.com/airlock-dev/airlock/pull/227) |
| [#217](https://github.com/airlock-dev/airlock/issues/217) | An approved call can run twice if the upstream error contains "session not found" | open; see [SECURITY.md](../SECURITY.md) | – |
| [#222](https://github.com/airlock-dev/airlock/issues/222) | Approving exactly the same call | change 1 | [PR #224](https://github.com/airlock-dev/airlock/pull/224) |

## How we want to keep this small

- Small, general fixes go upstream first. Each one that lands is a branch we delete.
- [phischdev/airlock](https://github.com/phischdev/airlock) exists for PushWarden and for the pull requests, it is not a product of its own.
- Airlock's license text also stays here: [`realm/airlock/LICENSE`](../realm/airlock/LICENSE).
