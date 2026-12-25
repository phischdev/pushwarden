# Airlock aus dem Quelltext, genau der geprüfte Stand:
# Commit e2057ba = Tag airlock-bot-v0.4.1. Kein fertiges Image, damit läuft, was gelesen wurde.
# Der volle Commit-Hash bestimmt den Inhalt; ein verschobener Tag ändert hier nichts.
# Basis-Images per Digest (Stand 2026-12-01). Update: neuer Digest, neu bauen, test-airlock.sh laufen lassen.
# Kein "# syntax=": sonst käme bei jedem Bau ein weiteres, ungepinntes Image dazu.

# Volles bookworm statt slim: bringt python3, make und g++ mit, so fällt apt (ohne Versionen) weg.
FROM node:22-bookworm@sha256:7c400d78797d8cbe3f6bb21d2227b86af4cd24b0014cc9f62ff989cc16de988e AS build
WORKDIR /app
ADD https://github.com/airlock-dev/airlock.git#e2057ba4899613c609e7047a2dbe4d11fafbf809 /app
# npm ci nimmt nur, was im Lockfile steht (mit Prüfsummen). --ignore-scripts: kein Paket führt beim
# Installieren eigenen Code aus. Einzige Ausnahme ist better-sqlite3 (das Protokoll), es braucht ein natives
# Modul und wird hier aus seinem Quelltext gebaut, nicht als Binärdatei geladen. nodedir = Header aus dem Image.
RUN npm ci --ignore-scripts \
  && npm_config_nodedir=/usr/local npm rebuild better-sqlite3 --build-from-source
# Warden patches, one per feature, in this order. They come after npm ci, so its layer stays cached.
#   session-in-request  the session the agent claims is part of the request (shown only)
#   grant-this-call     grants for exactly this call: same tool, same arguments
#   deny-grants         grants that deny, for a time or for good
#   policy-view         GET /admin/policy: the loaded rules per agent and tool, read-only
#   audit-pages         GET /audit in pages (before) and by call (request_id)
#   list-rules          POST /hitl/rules: one rule over several agents, groups and namespaces, replaced in one step;
#                       a block always wins; the audit log names the request or rule
#   forward-cancel      when the agent cancels, the MCP server behind Airlock is told
#   stable-session      server.session_id_key: session ids are derived from it, so rules per session survive a restart
#   approval-receipt    a provider with approval_receipt gets a one-time receipt with every approved call; its follow-up call
#                       tells the next provider what was approved, and the audit log links both;
#                       only a rule for exactly this call allows such a tool, blocks hold in every width
#   tool-groups-config  tool_groups (services, levels, includes) and agents.services, checked at start
#   tool-groups-resolve each tool of a service sits in one level, or is unsorted; levels of services without own ones
#                       come from the server hints
#   tool-groups-decide  agents with services are decided by nodes: a block wins, only allow follows includes,
#                       unsorted tools are refused
#   tool-groups-names   such agents see service_level_tool and call only by it; inside, the provider name counts
#   tool-groups-grants  rules over nodes (service, service:level); GET /admin/policy shows the tree
#   call-chain          every call to a provider carries a W3C traceparent; a call back with it is linked to its cause
#                       in the audit log (caused_by, trace_id), checked, granting nothing
#   gate-unknown-result only an explicit approval lets a call run, never a cancelled or unknown result
#   forward-meta        forward_meta: false keeps _meta of the agent from the provider; what Airlock sets still goes out
#   cli-env             inherit_env: false keeps the gateway's secrets from CLI tools
COPY session-in-request.patch grant-this-call.patch deny-grants.patch policy-view.patch audit-pages.patch list-rules.patch forward-cancel.patch stable-session.patch approval-receipt.patch \
  tool-groups-config.patch tool-groups-resolve.patch tool-groups-decide.patch tool-groups-names.patch tool-groups-grants.patch call-chain.patch \
  gate-unknown-result.patch forward-meta.patch cli-env.patch /tmp/
RUN patch -p1 --forward < /tmp/session-in-request.patch \
  && patch -p1 --forward < /tmp/grant-this-call.patch \
  && patch -p1 --forward < /tmp/deny-grants.patch \
  && patch -p1 --forward < /tmp/policy-view.patch \
  && patch -p1 --forward < /tmp/audit-pages.patch \
  && patch -p1 --forward < /tmp/list-rules.patch \
  && patch -p1 --forward < /tmp/forward-cancel.patch \
  && patch -p1 --forward < /tmp/stable-session.patch \
  && patch -p1 --forward < /tmp/approval-receipt.patch \
  && patch -p1 --forward < /tmp/tool-groups-config.patch \
  && patch -p1 --forward < /tmp/tool-groups-resolve.patch \
  && patch -p1 --forward < /tmp/tool-groups-decide.patch \
  && patch -p1 --forward < /tmp/tool-groups-names.patch \
  && patch -p1 --forward < /tmp/tool-groups-grants.patch \
  && patch -p1 --forward < /tmp/call-chain.patch \
  && patch -p1 --forward < /tmp/gate-unknown-result.patch \
  && patch -p1 --forward < /tmp/forward-meta.patch \
  && patch -p1 --forward < /tmp/cli-env.patch
# Nur tsc: die Web-Oberfläche (build:web) braucht "airlock gateway" nicht.
RUN npx --no-install tsc && npm prune --omit=dev --ignore-scripts

FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
ENV NODE_ENV=production
WORKDIR /app
# Gehört root: der Laufzeit-Nutzer darf sein eigenes Programm nicht ändern.
COPY --from=build /app/dist ./dist
COPY --from=build /app/node_modules ./node_modules
COPY --from=build /app/package.json ./package.json
USER 10010:10010
# Nur das Gateway. Das Entrypoint-Skript von Airlock entfällt, es setzt bloß --config.
ENTRYPOINT ["node", "/app/dist/index.js"]
CMD ["gateway", "--config", "/config/airlock.yaml"]
