# Harmless MCP server for the demo and for Airlock's acceptance test. The same base image as Airlock, by digest.
FROM node:22-bookworm-slim@sha256:be979e5523c76fa4d5ca4ebd3099078f220aa47ec39c48ad5b5df9314debd6eb
ENV NODE_ENV=production
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev --ignore-scripts
COPY server.mjs ./
USER 10012:10012
CMD ["node", "server.mjs"]
