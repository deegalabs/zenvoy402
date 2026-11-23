# DEMO ONLY (gate 2). Image with the explorer shim (zenvoy-gate2-shim), the mempool/block watcher
# for the payment time baseline (zenvoy-gate2-watch) and the demo merchant
# (zenvoy-demo-merchant: merchant keys and the throwaway TLS certificate). Built from
# `git archive <full commit sha>` of this repository, like the zenvoyd image (run.sh build).
# Same pinned base images as deploy/docker/Dockerfile.
FROM rust:1-bookworm@sha256:ade39a710ef85f3506cffcfec3e8a24ba090badef1dff2fb798f71d878833fea AS build
WORKDIR /src
COPY . .
RUN rustup show && cargo build --release --locked -p zenvoy-gate2-shim -p zenvoy-demo-merchant
# /work: where `zenvoy-demo-merchant init/cert` write; a fresh named volume inherits owner and mode.
RUN mkdir -p /out/work && chmod 0700 /out/work && chown 65532:65532 /out/work

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/release/zenvoy-gate2-shim /usr/local/bin/zenvoy-gate2-shim
COPY --from=build /src/target/release/zenvoy-gate2-watch /usr/local/bin/zenvoy-gate2-watch
COPY --from=build /src/target/release/zenvoy-demo-merchant /usr/local/bin/zenvoy-demo-merchant
COPY --from=build /out/ /
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/zenvoy-gate2-shim"]
