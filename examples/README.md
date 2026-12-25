# Examples

Each folder holds an `airlock.yaml` with servers, services and agents, a `warden.yaml` with domain and HTTPS, and where needed a `compose.override.yaml`, for one common setup. Copy the files into `compose/`, adjust them, then run `./warden apply`.

| Folder | For |
|---|---|
| [localhost](localhost) | One machine, no domain. You approve in the browser on the same machine. No push to your phone. |
| [server](server) | A server with a domain and HTTPS, push to your phone. |
| [mcpjungle](mcpjungle) | [MCPJungle](https://github.com/mcpjungle/MCPJungle) in front of all your MCP servers, including stdio ones and servers that need their own login. Each server behind it becomes a service of its own. |
