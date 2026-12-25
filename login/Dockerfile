# Images of the login module for the Compose setup (compose/login.yaml). nix/login-image.nix builds the same for NixOS.
#
#   --target login      warden-login: secret-store, browser-login, egress, agent-relay and the setup scripts (src/compose)
#   --target bitwarden  warden-login-bitwarden: the same plus Bitwarden's official CLI, which is GPL-3.0.
#                       Build it on your own machine only, never push or publish it.
#
# Node runs the TypeScript directly, there is no build step. No dependency has native code, so the packages are installed
# on the build machine's own platform and the result runs on amd64 and arm64 alike.
# Base images by digest (multi-arch index, 2026-12-22). To update: new digest, build, run compose/e2e/login.sh.

FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS deps
WORKDIR /app
COPY package.json package-lock.json ./
# Only what the lockfile names, with checksums. No package runs its own code while installing.
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund
COPY src ./src
# One node path for both final images, so compose/login.yaml can name it in health checks
RUN mkdir -p /out/usr/local/bin && ln -s /nodejs/bin/node /out/usr/local/bin/node

FROM --platform=$BUILDPLATFORM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS bw
WORKDIR /bw
COPY bitwarden/package.json bitwarden/package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts --no-audit --no-fund

# No shell, no package manager.
FROM gcr.io/distroless/nodejs22-debian12@sha256:8a3e96fe3345b5d83ecec2066e7c498139a02a6d1214e4f6c39f9ce359f3f5bc AS login
COPY --from=deps /out/ /
COPY --from=deps /app /app
WORKDIR /app
ENV NODE_ENV=production
USER 10017:10017
ENTRYPOINT ["/usr/local/bin/node", "--disable-warning=ExperimentalWarning"]

# The CLI starts with "#!/usr/bin/env node", so this one needs Debian's userland. It only ever runs secret-store.
FROM node:22-bookworm-slim@sha256:c88745c2d38bc82ba20d2bdfdb18423b1d2b8968dbcfc6dbae140044ed14b31e AS bitwarden
COPY --from=deps /app /app
COPY --from=bw /bw /bw
WORKDIR /app
ENV NODE_ENV=production BW_BIN=/bw/node_modules/.bin/bw
USER 10016:10016
ENTRYPOINT ["/usr/local/bin/node", "--disable-warning=ExperimentalWarning"]
