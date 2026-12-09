# Builds one image holding hbbs (ID server, API and web console), hbbr (relay) and
# rustdesk-utils. Build from the repository root, with the hbb_common submodule checked out:
#
#   git submodule update --init
#   docker build -t yu-desk .

FROM node:24-alpine AS web
WORKDIR /web
ENV COREPACK_ENABLE_DOWNLOAD_PROMPT=0
RUN corepack enable
COPY web/package.json web/pnpm-lock.yaml web/pnpm-workspace.yaml ./
RUN pnpm install --frozen-lockfile
COPY web/ ./
RUN pnpm build

FROM rust:1.99-slim-trixie AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends build-essential cmake pkg-config libssl-dev \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY . .
RUN cargo build --release --locked --bin hbbs --bin hbbr --bin rustdesk-utils

FROM debian:trixie-slim
# Certificates are needed to reach the single sign-on provider over HTTPS. The package also
# brings in the OpenSSL library the binaries link against.
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/hbbs /src/target/release/hbbr /src/target/release/rustdesk-utils /usr/bin/
COPY --from=web /web/dist /usr/share/yu-desk/web
ENV WEB_DIR=/usr/share/yu-desk/web \
    HOME=/root
# The key pair and the database live in the working directory, as in the upstream image,
# so an existing data directory can be mounted here unchanged.
WORKDIR /root
VOLUME /root
EXPOSE 21114 21115 21116 21116/udp 21117 21118 21119
CMD ["hbbs"]
