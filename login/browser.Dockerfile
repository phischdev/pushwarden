# Chromium in which browser-login signs in (login-browser in compose/login.yaml). nix/login-browser-image.nix is the NixOS twin.
# Debian's package, for amd64 and arm64. Security updates come with a rebuild: docker compose build --no-cache login-browser.
# Agents never reach it. It gets out only through the egress proxy, and runs with its own sandbox: compose/login/seccomp.json
# allows the namespaces it needs, so there is no --no-sandbox.
FROM debian:bookworm-slim@sha256:8fc23199a66929a35c183c2592c022cd5a99f07fd512fc0e1b9cee4b7329fe2c
RUN apt-get update \
  && apt-get install -y --no-install-recommends chromium fonts-dejavu-core fonts-noto-color-emoji \
  && rm -rf /var/lib/apt/lists/* \
  # for compose/login/agent-example.yaml: a fresh volume on /profile takes this owner
  && mkdir /profile && chown 10018:10018 /profile
USER 10018:10018
ENV HOME=/tmp
ENTRYPOINT ["/usr/lib/chromium/chromium", \
  "--headless=new", \
  # only inside its own network namespace; login-browser-cdp passes it on to browser-login
  "--remote-debugging-port=9222", \
  "--user-data-dir=/tmp/profile", \
  # localhost too goes to the proxy, which refuses it
  "--proxy-server=http://login-egress:3128", \
  "--proxy-bypass-list=<-loopback>", \
  # WebRTC would otherwise talk UDP past the proxy
  "--force-webrtc-ip-handling-policy=disable_non_proxied_udp", \
  "--no-first-run", "--no-default-browser-check", "--disable-background-networking", "--disable-component-update", \
  "--disable-default-apps", "--disable-sync", "--disable-features=Translate", "--password-store=basic", \
  "--disable-dev-shm-usage"]
CMD ["about:blank"]
