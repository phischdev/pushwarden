# NixOS module for all of Warden: Airlock, approval app, networks, relays, demo server. Layout: realm/compose.yaml.
#
# Small on purpose: Airlock is configured with its own configuration file, including services, levels (tool_groups) and
# agents; Warden translates nothing there. The caller provides the secrets (sops-nix, for example); the module knows only paths.
self:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.warden;
  stateDir = "/var/lib/realms/warden";
  image = import ./image.nix { inherit pkgs; repo = self; };
  relayImage = import ./relay-image.nix { inherit pkgs; };
  airlock = import ./airlock.nix { inherit pkgs; };

  # What Docker builds on the server
  airlockFiles = [ "Dockerfile" ]; # names the commit of the fork, so a new commit is a new tag
  probeFiles = [ "Dockerfile" "package.json" "package-lock.json" "server.mjs" ];
  buildFiles = map (n: "airlock/${n}") airlockFiles ++ map (n: "probe/${n}") probeFiles;
  source = name: ../realm + "/${name}";
  imageTag = import ./image-tag.nix { inherit lib; };

  composeFile = pkgs.writeText "warden-compose.yaml" (builtins.replaceStrings
    [ "@domain@" "@airlockEnv@" "@appEnv@" "@airlockConfig@" "@network@" "@upstream@" "@agentAliases@" "@airlockTag@" "@probeTag@" ]
    [ cfg.domain cfg.files.airlockEnv cfg.files.appEnv cfg.files.airlockConfig cfg.upstream.network cfg.upstream.address
      (builtins.toJSON cfg.upstream.agentRelayAliases)
      "${builtins.substring 0 7 airlock.rev}-${imageTag ../realm/airlock airlockFiles}" (imageTag ../realm/probe probeFiles) ]
    (builtins.readFile ../realm/compose.yaml));
  compose = "docker compose -p warden -f /etc/realms/warden/compose.yaml" + lib.concatMapStrings (f: " -f ${f}") cfg.extraCompose;
  path = description: lib.mkOption { type = lib.types.str; inherit description; };
in
{
  imports = [ ./login.nix (import ./render.nix self) ];

  options.services.warden = {
    enable = lib.mkEnableOption "Warden (Airlock and the approval app)";
    domain = lib.mkOption {
      type = lib.types.str;
      description = "Host name of the approval app. Passkeys, pushes and the app on the home screen are bound to it: never change it.";
    };
    airlockConfig = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Airlock's own airlock.yaml, with tool_groups and agents. Not needed with render.enable.";
    };
    harmlessFile = lib.mkOption { type = lib.types.path; description = "Tools that Warden shows as harmless, one per line."; };
    upstream.network = path "Docker network with the MCP server and the agents that run in containers.";
    upstream.address = path "The MCP server in that network, name:port.";
    upstream.agentRelayAliases = lib.mkOption {
      type = lib.types.listOf (lib.types.strMatching "[a-z0-9][a-z0-9.-]*");
      default = [ ];
      example = [ "gateway" ];
      description = "More names under which agents in the upstream network reach Airlock (through agents-relay). For agents whose configuration already names another host.";
    };
    files.airlockConfig = path "The finished airlock.yaml at runtime (renderedConfig with the hashes filled in), readable for UID 10010.";
    files.airlockEnv = path "MANAGEMENT_API_SECRET, WARDEN_HOOK_TOKEN and whatever else airlock.yaml needs.";
    files.appEnv = path "WARDEN_AIRLOCK_SECRET, WARDEN_HOOK_TOKEN.";
    extraCompose = lib.mkOption { type = lib.types.listOf lib.types.path; default = [ ]; internal = true; description = "More Compose files, from parts such as nix/login.nix."; };
    extraImages = lib.mkOption { type = lib.types.listOf lib.types.path; default = [ ]; internal = true; description = "The images for them."; };
    renderedConfig = lib.mkOption {
      type = lib.types.str; readOnly = true;
      description = "airlock.yaml as it is; the caller only fills in the hashes.";
    };
  };

  config = lib.mkIf cfg.enable {
    services.warden.renderedConfig = if cfg.render.enable then "" else builtins.readFile cfg.airlockConfig;

    assertions = [{
      assertion = cfg.render.enable || cfg.airlockConfig != null;
      message = "services.warden: set airlockConfig or render.enable.";
    } {
      assertion = cfg.render.enable || lib.hasInfix "session_id_key:" cfg.renderedConfig;
      message = "services.warden: airlock.yaml needs server.session_id_key (a random value of its own, e.g. \"\${SESSION_ID_KEY}\" from files.airlockEnv). Without it, rules for a session do not survive a restart.";
    }];
    # Without a valid Airlock configuration there is no new system.
    system.checks = lib.optional (!cfg.render.enable) (airlock.configCheck cfg.renderedConfig);

    # mode makes them real files: in a build folder, Docker follows no link into the Nix store.
    environment.etc = lib.listToAttrs (map
      (name: lib.nameValuePair "realms/warden/${name}" { source = source name; mode = "0444"; }) buildFiles) // {
      "realms/warden/harmless" = { source = cfg.harmlessFile; mode = "0444"; };
      "realms/warden/compose.yaml".source = composeFile;
      # Acceptance test: sudo bash /etc/realms/warden/test-airlock.sh
      "realms/warden/test-airlock.sh".source = ../realm/test-airlock.sh;
      # A harmless test request to your phone: sudo bash /etc/realms/warden/test-request.sh
      "realms/warden/test-request.sh".source = ../realm/test-request.sh;
    };

    # Users without an account on the host; the same numbers as in compose.yaml, Dockerfile and image.nix.
    systemd.tmpfiles.rules = [
      "d ${stateDir} 0755 root root -"
      # The audit log with the arguments of the calls
      "d ${stateDir}/airlock 0700 10010 10010 -"
      # Passkeys, sessions, push subscriptions and the push key
      "d ${stateDir}/warden 0700 10011 10011 -"
    ];

    systemd.services.realm-warden = {
      description = "Warden realm (Airlock and approval app)";
      wantedBy = [ "multi-user.target" ];
      after = [ "docker.service" "network-online.target" ];
      requires = [ "docker.service" ];
      wants = [ "network-online.target" ];
      restartTriggers = [ image relayImage composeFile cfg.harmlessFile cfg.renderedConfig ] ++ cfg.extraCompose ++ cfg.extraImages ++ map source buildFiles;
      path = [ pkgs.docker ];
      serviceConfig = {
        Type = "oneshot";
        RemainAfterExit = true;
        # The first time, Docker builds Airlock including better-sqlite3 from source (several minutes).
        TimeoutStartSec = "20min";
      };
      # --wait: the service counts as started only once Airlock is healthy. Otherwise nobody would notice a rejected
      # configuration (the container restarts forever).
      script = ''
        docker load -q -i ${image}
        docker load -q -i ${relayImage}
        ${lib.concatMapStringsSep "\n" (i: "docker load -q -i ${i}") cfg.extraImages}
        # Without --build, Docker builds only images that are missing (building Airlock takes 3 GB of disk for a while).
        # The tags in compose.yaml are hashes of airlock/ and probe/, so a change there always means a missing image.
        ${compose} up -d --remove-orphans --wait --wait-timeout 180
      '';
      preStop = "${compose} down";
    };
  };
}
