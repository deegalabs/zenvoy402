# DEMO ONLY (gate 2). CipherPay's facilitator (cipherpay-api, MIT) built from a pinned commit.
# The source is fetched by its 40-character commit id inside the build and the checked-out HEAD is
# compared with it, so git's object hashes verify what is built. Nothing from this image is
# redistributed. Base images are pinned by digest. Mirrors the upstream Dockerfile at that commit
# (rust 1.97.1, debian bookworm-slim, uid 10001); apt packages are not pinned.
# Build: run.sh build (context is this file alone, on stdin).
FROM rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS builder
ARG CIPHERPAY_API_SHA
RUN test "${#CIPHERPAY_API_SHA}" -eq 40 \
 && git init -q /app && cd /app \
 && git fetch -q --depth 1 https://github.com/atmospherelabs-dev/cipherpay-api.git "$CIPHERPAY_API_SHA" \
 && git -c advice.detachedHead=false checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$CIPHERPAY_API_SHA" \
 && mkdir -p /prov \
 && echo "commit $(git rev-parse HEAD)" > /prov/cipherpay-api.txt \
 && echo "tree $(git rev-parse 'HEAD^{tree}')" >> /prov/cipherpay-api.txt \
 && echo "git-archive-sha256 $(git archive --format=tar HEAD | sha256sum | cut -d' ' -f1)" >> /prov/cipherpay-api.txt
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev && rm -rf /var/lib/apt/lists/*
WORKDIR /app
RUN cargo build --release --locked && sha256sum target/release/cipherpay >> /prov/cipherpay-api.txt

FROM debian:bookworm-slim@sha256:734a72b3d6142a71993b4bc580ca01d8ca687f77a2c422d96a961d3376b179bc
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libssl3 curl \
 && rm -rf /var/lib/apt/lists/* && useradd --system --uid 10001 cipherpay && mkdir /data && chown cipherpay /data
COPY --from=builder /app/target/release/cipherpay /usr/local/bin/cipherpay
COPY --from=builder /prov/ /usr/local/share/gate2/
USER cipherpay
WORKDIR /data
# Loopback only: the seller shares this network namespace; nothing else may reach port 3080.
ENV API_HOST=127.0.0.1 DATABASE_URL=sqlite:/data/cipherpay.db
CMD ["cipherpay"]
