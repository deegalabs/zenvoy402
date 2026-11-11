# zenvoyd container image (issue #14, ADR-0016). Build from the repository root:
#   docker compose -f deploy/docker/compose.yaml build
# Runtime: distroless (no shell, no package manager), non-root uid 65532, group 10500
# ("zenvoy-agents": the group that may use the agent socket). Testnet by default.

FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
# rust-toolchain.toml pins the exact compiler; rustup installs it here.
RUN rustup show && cargo build --release --locked -p zenvoyd
# Mount points with the ownership named volumes inherit on first use.
RUN mkdir -p /out/data /out/run-zenvoy && chmod 0700 /out/data && chmod 0750 /out/run-zenvoy

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/zenvoyd /usr/local/bin/zenvoyd
COPY --from=build --chown=65532:10500 /out/data /data
COPY --from=build --chown=65532:10500 /out/run-zenvoy /run/zenvoy
USER 65532:10500
ENTRYPOINT ["/usr/local/bin/zenvoyd", "--dir", "/data/testnet", "--socket", "/run/zenvoy/zenvoyd.sock"]
CMD ["run", "--socket-mode", "660"]
