# DEMO ONLY (gate 2). Our Express wrapper (seller/server.mjs) around CipherPay's @cipherpay/x402
# middleware (MIT), built from git at a pinned commit: the source is fetched by its 40-character
# commit id and the checked-out HEAD is compared with it. npm installs run with --ignore-scripts
# from lockfiles (theirs and ours). Base images are pinned by digest. Nothing is redistributed.
# Build context (on stdin): `git archive <sha>` of this file and demo/gate2-cipherpay/seller
# (package.json, package-lock.json, server.mjs), paths relative to the repository root.
FROM rust:1.97.1-bookworm@sha256:0e2bcaef56d041a486784e54104a81aebe0da44bd03019bd70bc0401e42e4a97 AS src
ARG CIPHERPAY_X402_SHA
RUN test "${#CIPHERPAY_X402_SHA}" -eq 40 \
 && git init -q /x402 && cd /x402 \
 && git fetch -q --depth 1 https://github.com/atmospherelabs-dev/cipherpay-x402.git "$CIPHERPAY_X402_SHA" \
 && git -c advice.detachedHead=false checkout -q FETCH_HEAD \
 && test "$(git rev-parse HEAD)" = "$CIPHERPAY_X402_SHA" \
 && mkdir -p /prov \
 && echo "commit $(git rev-parse HEAD)" > /prov/cipherpay-x402.txt \
 && echo "tree $(git rev-parse 'HEAD^{tree}')" >> /prov/cipherpay-x402.txt \
 && echo "git-archive-sha256 $(git archive --format=tar HEAD | sha256sum | cut -d' ' -f1)" >> /prov/cipherpay-x402.txt \
 && rm -rf .git

FROM node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54 AS build
COPY --from=src /x402 /build/x402
COPY --from=src /prov /prov
WORKDIR /build/x402
RUN npm ci --ignore-scripts --no-audit --no-fund && ./node_modules/.bin/tsc \
 && mkdir -p /opt/x402 && cp -r dist package.json LICENSE /opt/x402/ \
 && (cd /opt/x402 && find dist -type f -name '*.js' | sort | xargs sha256sum) > /prov/cipherpay-x402-dist.sha256
WORKDIR /app
COPY demo/gate2-cipherpay/seller/package.json demo/gate2-cipherpay/seller/package-lock.json ./
RUN npm ci --ignore-scripts --omit=dev --no-audit --no-fund
COPY demo/gate2-cipherpay/seller/server.mjs ./
RUN sha256sum server.mjs package.json package-lock.json > /prov/seller.sha256

FROM node:24-bookworm-slim@sha256:dc26ae92c9fb15cf6b1d63e20f0944b2efe0f115b20e00be48fb23fceb061c54
COPY --from=build /opt/x402 /opt/x402
COPY --from=build /app /app
COPY --from=build /prov /usr/local/share/gate2
WORKDIR /app
USER node
CMD ["node", "/app/server.mjs"]
