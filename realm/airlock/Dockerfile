# Airlock from source, exactly the version that was reviewed: commit e2057ba = tag airlock-bot-v0.4.1. No ready-made image,
# so what runs is what was read. The full commit hash fixes the content; a moved tag changes nothing here.
# Base images by digest (2026-12-01). To update: new digest, build again, run test-airlock.sh.
# No "# syntax=": it would pull another, unpinned image into every build.

# Full bookworm instead of slim: it brings python3, make and g++, so there is no apt step without versions.
FROM node:22-bookworm@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e AS build
WORKDIR /app
ADD https://github.com/airlock-dev/airlock.git#e2057ba4899613c609e7047a2dbe4d11fafbf809 /app
# npm ci takes only what the lock file names, with checksums. --ignore-scripts: no package runs its own code while
# installing. The one exception is better-sqlite3 (the audit log): it needs a native module, which is built from source here
# instead of being downloaded. nodedir = the headers from the image.
RUN npm ci --ignore-scripts \
  && npm_config_nodedir=/usr/local npm rebuild better-sqlite3 --build-from-source
# Warden patches, in the order of the file series, which also says what each one does. They come after npm ci, so its layer
# stays cached.
COPY series *.patch /tmp/patches/
RUN set -e; grep -v -e '^#' -e '^$' /tmp/patches/series > /tmp/patches/names; \
  while read -r name; do patch -p1 --forward < "/tmp/patches/$name"; done < /tmp/patches/names
# Only tsc: "airlock gateway" does not need the web interface (build:web).
RUN npx --no-install tsc && npm prune --omit=dev --ignore-scripts

FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
ENV NODE_ENV=production
WORKDIR /app
# Owned by root: the user it runs as must not change its own program.
COPY --from=build /app/dist ./dist
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
USER 10010:10010
# Only the gateway. Airlock's own entrypoint script is left out, it does nothing but set --config.
ENTRYPOINT ["node", "/app/dist/index.js"]
CMD ["gateway", "--config", "/config/airlock.yaml"]
