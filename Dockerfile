# syntax=docker/dockerfile:1
# Every third-party image is pinned by digest (tag kept for readability). Tags are mutable and
# Trivy itself had a tag-hijack incident in 2026, so a tag alone is never trusted.

# node:26-alpine (OCI index digest)
FROM node:26-alpine@sha256:df75aada7d777a1df91caffb68473c444bd6c9704280d878e6d66b4f638a58d3 AS base
WORKDIR /app

# --- deps: all dependencies (incl. dev) from the committed lockfile ---
FROM base AS deps
COPY package.json package-lock.json ./
RUN npm ci

# --- build: compile TypeScript to dist/ ---
FROM deps AS build
COPY tsconfig.json tsconfig.build.json ./
COPY src ./src
RUN npm run build

# --- runtime: production dependencies only, non-root ---
FROM base AS runtime
ENV NODE_ENV=production \
    TRIVY_CACHE_DIR=/tmp/trivy-cache
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && npm cache clean --force
COPY --from=build /app/dist ./dist
COPY config ./config
# aquasec/trivy:0.77.0 (OCI index digest). Copied, not downloaded by URL, so the binary is
# exactly what that digest contains. Same digest as the trivy-server in docker-compose.yml.
COPY --from=aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 /usr/local/bin/trivy /usr/local/bin/trivy
RUN mkdir -p /tmp/trivy-cache && chown node:node /tmp/trivy-cache
USER node
CMD ["node", "dist/api/main.js"]
