FROM node:26-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --ignore-scripts
COPY web/ ./
RUN npm run build

FROM rust:1-slim-bookworm AS build
RUN apt-get update && apt-get install -y --no-install-recommends gcc libc6-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY examples examples
COPY --from=web /src/web/dist web/dist
RUN cargo build --release --locked -p argus -p argus-worker

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends git openssh-client ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --create-home argus && mkdir /data && chown argus /data \
    # mounted sources belong to another user; scans never run anything from their repositories
    && git config --system --add safe.directory '*'
COPY --from=build /src/target/release/argus /usr/local/bin/argus
COPY --from=build /src/target/release/argus-worker /usr/local/bin/argus-worker
USER argus
EXPOSE 7878
CMD ["argus", "serve", "--addr", "0.0.0.0:7878", "--data", "/data", "--allow-path", "/workspace"]
