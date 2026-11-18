# zenvoyd container image (issue #14, ADR-0016). Build from the repository root:
#   docker compose -f deploy/docker/compose.yaml build
# Runtime: distroless (no shell, no package manager), uid and gid 10499 (not the shared distroless
# uid 65532). Group 10500 ("zenvoy-agents", the group that may use the agent socket) owns only
# /run/zenvoy, which is setgid so the socket inherits it. Testnet by default.
# Base images are pinned by digest. Update them deliberately, in their own commit, after reading the
# new digest from the registry (docker buildx imagetools inspect <tag>).

FROM rust:1-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS build
WORKDIR /src
COPY . .
# rust-toolchain.toml pins the exact compiler; rustup installs it here.
RUN rustup show && cargo build --release --locked -p zenvoyd
# Mount points with the ownership and mode named volumes inherit on first use. Owner and mode are set
# here and copied as one tree: `COPY --chown` of a directory drops its mode (setgid included), so the
# socket directory would lose the group that lets the agents reach the socket.
RUN mkdir -p /out/data /out/run/zenvoy && chmod 0700 /out/data && chmod 2750 /out/run/zenvoy \
 && chown 10499:10499 /out/data && chown 10499:10500 /out/run/zenvoy

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/release/zenvoyd /usr/local/bin/zenvoyd
COPY --from=build /out/ /
USER 10499:10499
ENTRYPOINT ["/usr/local/bin/zenvoyd", "--log-json", "--dir", "/data/testnet", "--socket", "/run/zenvoy/zenvoyd.sock"]
CMD ["run", "--socket-mode", "660"]
