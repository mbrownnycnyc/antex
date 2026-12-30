# ANTEX image: one image, role chosen by the command (control | edge | engine | decoys | all).
# Build from the ANTEX repo root:  docker build -f deploy/Dockerfile -t antex:0.2 .
FROM node:24-bookworm-slim AS web
WORKDIR /src
COPY package.json package-lock.json ./
COPY web/package.json web/package.json
# Optional deps must stay ON here: Rollup (under Vite) ships its native binary as the optional package
# @rollup/rollup-linux-x64-gnu, and `--omit=optional` drops it ("Cannot find module", npm/cli#4828).
# This stage is build-only and discarded; the runtime deps stage below still omits optionals.
RUN npm ci --workspace=web --include-workspace-root --ignore-scripts=false
COPY web web
# The console shares types and tables with the platform (web/src/mock.ts). platform/test/image.test.ts
# fails when a stage misses a file that its code imports.
COPY platform/src platform/src
# The commit shown as the console version (rail footer); .git is not in the build context.
# docker build --build-arg BUILD_REV=$(git rev-parse HEAD) ...  (empty: version without commit)
ARG BUILD_REV=""
RUN BUILD_REV="$BUILD_REV" npm --workspace=web run build

# Runtime dependencies (ssh2 for the SSH decoy), installed from the lockfile at image build time.
# Scripts stay off: ssh2's only install script builds an optional native speedup (cpu-features).
FROM node:24-bookworm-slim AS deps
WORKDIR /src
COPY package.json package-lock.json ./
COPY web/package.json web/package.json
RUN npm ci --omit=dev --workspaces=false --include-workspace-root --omit=optional --ignore-scripts

FROM node:24-bookworm-slim
# Node >= 23.6 runs the TypeScript directly (type stripping); node 24 satisfies package.json engines.
ENV NODE_ENV=production ANTEX_DATA_DIR=/data
# openssl: the control console serves HTTPS by default, auto-generating a self-signed
# certificate on first start (docker/ensure-tls.sh) unless the operator supplies one or opts out.
RUN apt-get update && apt-get install -y --no-install-recommends openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
# Node runs the TypeScript directly (type stripping); the only runtime dependency is ssh2 (deps stage).
COPY --from=deps /src/node_modules node_modules
COPY engine/package.json engine/package.json
COPY engine/src engine/src
COPY platform/src platform/src
COPY config config
COPY docker docker
COPY package.json package.json
COPY --from=web /src/web/dist web/dist
RUN mkdir -p /data && chown node:node /data && chmod 0755 docker/ensure-tls.sh
USER node
VOLUME ["/data"]
EXPOSE 8950 8080 8944
# Default probe is the control plane; compose overrides it per role (engine: /healthz, others: liveness file).
HEALTHCHECK --interval=30s --timeout=6s --start-period=40s --retries=3 CMD ["node", "platform/src/healthcheck.ts", "http://127.0.0.1:8950/api/health"]
# The entrypoint ensures the control console has a TLS cert (HTTPS by default), then execs main.ts <role>.
ENTRYPOINT ["/app/docker/ensure-tls.sh"]
CMD ["all"]
