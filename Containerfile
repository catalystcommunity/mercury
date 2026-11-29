# Mercury server image. Three stages: the Rust server, the Zest web UI,
# and a slim runtime.
FROM rust:1.100.0-trixie AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates
RUN cargo build --release --locked -p mercuryd && strip target/release/mercuryd

FROM node:22-bookworm-slim AS ui
WORKDIR /ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci --ignore-scripts && npm rebuild esbuild
COPY ui/ ./
RUN npm run build

FROM debian:trixie-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/mercury --create-home mercury
COPY --from=builder /src/target/release/mercuryd /usr/local/bin/mercuryd
COPY --from=ui /ui/dist /usr/local/share/mercury/ui
ENV MERCURY_UI_DIR=/usr/local/share/mercury/ui \
    MERCURY_DATA_DIR=/var/lib/mercury \
    MERCURY_LISTEN=0.0.0.0:8080
USER 10001
WORKDIR /var/lib/mercury
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/mercuryd"]
CMD ["serve"]
