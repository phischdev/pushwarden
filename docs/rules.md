# Rules

A rule has three parts and a direction:

| | Choices |
|---|---|
| **Who** | a group, an agent, or one session of it |
| **What** | a service, a level, one tool, or exactly this call |
| **Time** | 15 minutes or always |
| | **Approve** or **Block** |

You create it from a waiting request: pick Who, What and Time, then confirm with your passkey. The narrowest choice is preselected, so a plain **Approve once** means this single call.

## Order

For every call:

1. Does the agent have the service (`services` in `airlock.yaml`)? If not, the tool does not exist for it.
2. Does a **block** match, from the file or a rule? Then it is refused. A block always wins, also over a narrower approval.
3. Is the tool in no level of a service that has levels? Then it is refused until you sort it.
4. Does an **approval** match, or is the tool on `allow`? Then it runs.
5. Otherwise it waits for you.

Entries cover what lies below them, including tools you add to that level later. If a level `includes` others, an approval opens those too, and the app says so; a block never does. To make an exception from a block, block the siblings instead.

Calls that Airlock marks as suspicious (*escalated*) are never covered by a broad approval; they always ask, and only offer once or deny.

## Denying

- **Deny** refuses this one call. The agent may ask again.
- **Block** for 15 minutes or always refuses matching calls without another push.

Refusing a single call and revoking an approval need a signed-in device, but no passkey check. Everything else does: approving, creating any rule, lifting a block, and adding or removing a passkey.

Buttons react only after they have been in place for a moment. This keeps you from approving a request that just slid under your finger.

## Emergency stop

Denies everything that is waiting, revokes timed approvals and approves nothing new until you lift it with your passkey. It survives a restart. It does **not** stop calls that are already running, or tools on `allow`. To cut everything off, run `./warden stop`.

## Log

Every call with client, tool, result, and whether you or a rule decided. The gateway's audit log contains the arguments, so treat its volume as confidential. The app's own record has no arguments and is deleted after 90 days.
