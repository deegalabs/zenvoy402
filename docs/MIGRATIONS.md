# Migration notes

What an operator must do, or must know, when a change refuses a configuration that loaded before, or changes what a file means. Newest first. Each note names its issue and its ADR.

## 2026-12-07: path and method scope per domain (#200)

**What changed.** A `[domains."<host>"]` rule may carry two optional keys (ADR-0010 amendment 2026-12-07, I-203):

```toml
[domains."api.example.com"]
pay_to = "utest1..."
max_price_zats = 10000
paths = ["/v1/reports/"]   # path prefixes; "/" means the whole host
methods = ["GET"]          # from GET, HEAD, POST, PUT, DELETE, upper case
```

A prefix ending in `/` covers what lies under it; any other prefix covers itself and what lies under it at a `/` (`/api` covers `/api` and `/api/x`, not `/apix`). The query and fragment are not compared.

**Existing policies.** Both keys are optional. A policy without them loads as before and covers the whole host with every method. No configuration that loaded before is refused.

**New refusals, only for policies that use the keys.** The policy is refused at load (fail closed, the daemon does not start) when a list is empty, when a path is not in the scope grammar (it must start with `/`; only letters, digits and `- . _ ~ / : @ + , =`; no `.`, `..` or empty segment except a trailing `/`), or when a method is not one of the five above in upper case. At request time, a scoped domain refuses (`merchant_not_allowed`, nothing sent) any request path outside that grammar, including percent-encoded paths, even when it would fall under a prefix after decoding. If a merchant's URLs need `%`-encoding, leave that domain unscoped and say so in an issue.

**Rollback.** A binary built before this change refuses a policy that uses `paths` or `methods` (unknown field), so the daemon does not start. Remove both keys before going back to an older binary.

**Known limit.** An agent can learn which paths and methods are in scope by asking for them: each refusal comes before any request and writes no ledger line (the operator's log has it). It is bounded by the agent API's request limits (ADR-0017).
