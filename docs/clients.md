# Connecting agents

Each agent needs an entry under `agents` in `airlock.yaml` and a token from `./warden token <agent>`. Its address is

```
https://<your domain>/agents/<agent>/mcp        from other devices
http://127.0.0.1:4111/agents/<agent>/mcp        on the same machine
```

Keep the token out of files that you commit. The examples read it from an environment variable.

**Remove the direct route.** If the agent still has GitHub configured as its own MCP server, it can go around the gate.

## A reason for every call that waits

Tools that need your approval get a required field `_airlock.reason` in their input schema, and their description says so. The agent fills it with one sentence on why it wants to make the call; you see it on the request. A call without it is refused at once with a hint, and agents normally retry with a reason. Calls that run without asking do not need it.

## Timeouts

A call waits until you answer. Most clients give up long before that, and then the request disappears from the app. Set the client's limit a little above `approval_timeout`. The examples fit the default of 30 minutes.

## Claude Code

`.mcp.json` in a project, or the same entry in your user configuration:

```json
{
  "mcpServers": {
    "warden": {
      "type": "http",
      "url": "https://warden.example.com/agents/claude-code/mcp",
      "headers": { "Authorization": "Bearer ${WARDEN_TOKEN}" },
      "timeout": 1860000
    }
  }
}
```

`timeout` is in milliseconds. Without it, calls to HTTP servers end after 60 seconds by default ([environment variables](https://code.claude.com/docs/en/env-vars), [MCP](https://code.claude.com/docs/en/mcp)).

## Codex

`~/.codex/config.toml`:

```toml
[mcp_servers.warden]
url = "https://warden.example.com/agents/codex/mcp"
bearer_token_env_var = "WARDEN_TOKEN"
tool_timeout_sec = 1860
```

The default for `tool_timeout_sec` is 60 ([configuration reference](https://learn.chatgpt.com/docs/config-file/config-reference)).

## Any other client

It must speak MCP over streamable HTTP and send `Authorization: Bearer <token>`. Raise its tool timeout as above.

## Sessions

A client can name the conversation a call belongs to. The app shows it, and a rule can be limited to it. Any of these work:

- header `X-Airlock-Session-Id: release-notes`
- address ending in `?session=release-notes`

Allowed are letters, digits and `. _ : @ -`; other names are ignored. **The session is only claimed by the agent.** It helps you to keep things apart, but it does not separate agents that share a token.

## Tested

The automated test uses a plain HTTP client. The author uses Claude Code and one other agent every day through the NixOS setup. The Codex example follows its documentation and is untested.
