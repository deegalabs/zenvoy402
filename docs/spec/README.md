# Specifications

Start here to build a seller, a wallet or an agent tool that works with Zenvoy402.

Everything here is a draft, is supported on testnet only and has had no external review. We extend existing formats instead of defining a new payment scheme: the base is x402 v2 with the `exact` scheme on Zcash.

## Choose your path

| You are building | Follow | You are compatible when |
|---|---|---|
| **A seller** that accepts payments from Zenvoy402 | The [wire format](x402-zcash-client.md#1-wire-format-unchanged-from-the-cipherpay-exact-scheme) and the [client's checks](x402-zcash-client.md#2-client-validation-zenvoy402-is-stricter-than-the-wire-format-requires). Also [retry and idempotency](x402-zcash-client.md#4-retry-and-idempotency) and the [seller checklist](#seller-checklist) below | On testnet, with an operator policy that allows your domain and price, Zenvoy402 pays your 402 and gets a 2xx answer to the retry |
| **A seller that ties each payment to one request** | All of the above, plus the server rules of the memo binding: [issuing (S1-S5)](x402-zcash-client.md#32-server-rules-issuing) and [verifying (V0-V8)](x402-zcash-client.md#33-server-rules-verifying) | Your server follows S1-S5 and V0-V8 and gives the expected answer to the [server vectors](x402-zcash-client.md#34-server-conformance-vectors). The vectors do not cover finding the transaction on chain (V3) or your confirmation rule (V5), and today they run only as tests of our demo merchant. Vectors marked "demo" are not rules; SHOULD ones are recommendations |
| **A wallet or another buyer** | The wire format, the [client's checks](x402-zcash-client.md#2-client-validation-zenvoy402-is-stricter-than-the-wire-format-requires), the [client rules (C1-C5)](x402-zcash-client.md#31-client-rules) and [retry and idempotency](x402-zcash-client.md#4-retry-and-idempotency) | Set to testnet, it accepts every `accept-*` challenge and refuses every `reject-*` one in the [test fixtures](../../crates/zenvoy-x402/tests/fixtures/cipherpay/) (plain JSON; base64-encode it for the header). They test section 2 and C2 only, and we wrote them from our own spec |
| **An agent tool** that asks Zenvoy402 to pay | The [agent API](../API.md) | Your tool handles the documented error codes. It never needs a key |

These checks cover only the cases they list. Passing them does not show that an implementation is safe to hold money.

### Seller checklist

- Serve `https` on a public address, at a URL without a port number (not even `:443`), and do not redirect.
- Use one stable `payTo` per domain. The operator pins it, and Zenvoy402 refuses any other address.
- `payTo` is a Revision 0 Unified Address with an Orchard receiver.
- Your wallet must detect Ironwood outputs: that is where the payment arrives.

## Status

| Piece | State |
|---|---|
| [x402 client profile](x402-zcash-client.md) (sections 1, 2, 3.1 and 4) | Draft, implemented in Zenvoy402 |
| [Memo binding, server rules](x402-zcash-client.md#3-memo-binding-extension-optional) (3.2 and 3.3) | Draft. In this repository only the demo merchant follows them |
| Memo binding as an x402 v2 extension | Planned (#206). Today it is read from `extra.memoBinding` |
| Test vectors with their expected outcome, for any implementation | Planned (#245) |
| Isolation profile: what a deployment must show to claim that the agent and the daemon run as different OS principals | Planned (#171). Today: [ADR-0023](../adr/0023-isolation-precondition-and-trusted-artefacts.md) |
| Many small payments to one seller | Design question (#168) |

The memo binding carries a version number. A client refuses a version it does not know, so an incompatible change needs a new number.

## Zcash standards this builds on

Status as published in [zcash/zips](https://github.com/zcash/zips) on 2026-12-25.

| ZIP | Status | How it is used here |
|---|---|---|
| [302](https://zips.z.cash/zip-0302), memo format | Draft | The binding is a UTF-8 text memo |
| [316](https://zips.z.cash/zip-0316), Unified Addresses | Revision 0 Active | `payTo` is a Unified Address with the prefix `utest1` or `u1`. Revision 2 addresses are refused |
| [317](https://zips.z.cash/zip-0317) and [2009](https://zips.z.cash/zip-2009), fees | 317 Revision 1 Active; 2009 Proposed | The network fee ([ADR-0038](../adr/0038-zip2009-fee-at-the-target-height.md)) |
| [229](https://zips.z.cash/zip-0229) and [258](https://zips.z.cash/zip-0258), v6 transactions and NU6.3 | Final | Payments are v6 transactions into the Ironwood pool |

[ZIP 231](https://zips.z.cash/zip-0231) (Draft) would change how memos are carried. The binding would need a review if it is adopted.

No ZIP covers the memo binding. Its specification is maintained in this repository.

## Propose a change

Open an issue that names the rule (for example V4 or C2), the case it gets wrong and the answer you expect. We ask that a rule change come with a test vector that fails without it. [CONTRIBUTING.md](../../CONTRIBUTING.md) covers commits and pull requests.

If the case could lose money or leak data, do not open an issue: report it privately as [SECURITY.md](../../SECURITY.md) says.
