# NixOS

The flake exports `nixosModules.default`. It is what the author runs. It covers the same parts as the compose setup, with stricter networking, and it can also run the experimental login modules.

It is less convenient so far: you bring your own secret management (for example [sops-nix](https://github.com/Mic92/sops-nix)), an MCP server in an existing Docker network, and a reverse proxy with HTTPS.

```nix
{
  inputs.warden.url = "github:phischdev/pushwarden";

  # in your system configuration:
  imports = [ inputs.warden.nixosModules.default ];

  virtualisation.docker.enable = true;
  services.warden = {
    enable = true;
    domain = "warden.example.com";
    harmlessFile = ./harmless;                 # may be empty
    upstream = { network = "mcp"; address = "mcpjungle:8080"; };

    render = {
      enable = true;
      settings = { domain = "warden.example.com"; https = "none"; };       # warden.yaml
      airlock = {                                                          # airlock.yaml
        providers.jungle = { type = "http"; url = "http://mcpjungle:8080/mcp"; };
        tool_groups.github = {
          match = "jungle/github__*";
          levels = { read.tools = [ "list_*" ]; elevated.tools = [ "merge_pull_request" ]; };
        };
        agents.claude-code = { services = [ "github" ]; allow = [ "github:read" ]; };
      };
      # Paths to files that exist at runtime
      files.hashes = "/run/secrets/warden-hashes.json";                    # { "claude-code": "<SHA-256 of its token>" }
      files.secret = "/run/secrets/warden-management";
    };
    files.airlockEnv = "/run/secrets/rendered/airlock.env";                # MANAGEMENT_API_SECRET, WARDEN_HOOK_TOKEN
    files.appEnv = "/run/secrets/rendered/app.env";                        # WARDEN_AIRLOCK_SECRET (the same value), WARDEN_HOOK_TOKEN
  };
}
```

`settings` and `airlock` have the same content as the two files in [configuration.md](configuration.md). A configuration that Airlock rejects stops the build. Instead of `render` you can pass a finished `airlock.yaml` with `airlockConfig` and `files.airlockConfig`; then the safety settings are up to you. `render` is covered by `nix flake check`, not by an end-to-end test.

The app listens on `10.87.0.10:8798` and the gateway on `10.87.0.10:4111`, reachable from the host only. Point your reverse proxy there.

For a passkey code, run the program in the app container with the argument `code`:

```bash
docker exec warden-warden-1 "$(docker inspect -f '{{index .Config.Entrypoint 0}}' warden-warden-1)" code
```
