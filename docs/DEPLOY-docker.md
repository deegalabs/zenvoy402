# Running zenvoyd with Docker Compose

Decisions: [ADR-0016](adr/0016-docker-deployment.md), [ADR-0020](adr/0020-compose-hardening.md). Testnet.

## Scope of the isolation claim

The isolation claim ([ADR-0023](adr/0023-isolation-precondition-and-trusted-artefacts.md)) is made for the boundary of a separate service user ([ADR-0012](adr/0012-isolated-reference-deployment.md)), which the native-Linux run exercised (one run, built from cc80b33); the hardened systemd unit has run on WSL2 only. The Docker Compose shapes described here are outside that claim until they are reviewed again. The hardening below still applies; it is not evidence for the claim.

## The one condition

Control of the Docker daemon is root on the host. The isolation between agent and daemon holds only if the agent's OS user **cannot reach Docker**. There is no isolation if the agent runs as a user that is in the `docker` group, owns a rootless Docker daemon, is the Docker Desktop user, or can use `/var/run/docker.sock`. Never mount that socket into an agent container. Docker Desktop on macOS and Windows therefore gives no agent isolation when the agent runs as the logged-in user.

Supported agent shapes:

1. **Agent in a container.** It mounts only the `zenvoy-sock` volume, is in group 10500 (`group_add: [10500]` or `user: "<uid>:10500"`) and has no Docker socket. Run it as a non-root uid (group 10500 alone does not make it non-root), with the hardening anchor from `compose.yaml`, never on `zenvoyd-net`, and without the Docker socket.
2. **Agent on the host as a dedicated OS user without Docker access.** Use `compose.host-agent.yaml`; setup commands are in that file. Only the socket directory is shared. Check that the user is not in the `docker` group (`id`), and keep the data in the named volume. Host assumptions: no other host account has uid 10499 (`getent passwd 10499` prints nothing) and gid 10500 has no member except the agent user (`getent group 10500`); if the gid is taken, change it everywhere together.

`docker compose run agent status` in `compose.yaml` is a check run by the operator, not how an agent calls zenvoyd. Do not pass `--pull always` to Compose: it overrides `pull_policy` and asks a registry for `zenvoyd-local:dev`.

## First start

```sh
C="docker compose -f deploy/docker/compose.yaml"
$C build
$C --profile operator run --rm operator init        # passphrase twice; never logged (log driver none)
$C up -d zenvoyd
docker attach --detach-keys="ctrl-q,ctrl-q" zenvoy402-zenvoyd-1   # type the passphrase ONCE, then ctrl-q ctrl-q
$C --profile agent run --rm agent status            # '"ok": true' when unlocked
```

The prompt was printed before you attached, so the screen may be empty. Once the daemon has read the passphrase it turns the terminal's echo off and prints `unlocked; terminal echo is off`, so a passphrase typed again is not echoed into the log; typing it twice is still pointless, because nothing reads it. Check first, so you do not attach to a daemon that is already running: `$C --profile agent run --rm agent status` (shape 1 and the default file), or, with `compose.host-agent.yaml`, as the agent user: `sudo -u zenvoy-agent zenvoyd --socket /srv/zenvoy/sock/zenvoyd.sock agent status`. An answer means it is unlocked: do not attach. Attach only on "connection refused" or a missing socket. "Connection refused" also happens for a few seconds after an unlock (longer with `--tor`); when in doubt, run `$C restart zenvoyd` and attach right after: a freshly started daemon always waits for the passphrase. A `busy` answer means the daemon is up and its connection slots are taken (a hostile or buggy agent can cause that); it does not mean the daemon is waiting for a passphrase. Do not press Ctrl-C in the attached session (it stops the daemon).

## Recipes (all through the operator service or a one-off container)

Stop the daemon first for anything that touches the ledger: `$C stop zenvoyd`.

- **Backup of the seed:** `$C --profile operator run --rm operator backup --allow-container`. `backup` refuses inside a container without that flag, which says the log driver is `none`; the operator service is never logged. Do this on a machine you trust, away from screen recording, and away from log collectors that read terminal sessions. Never run `backup` through the `zenvoyd` service. The data volume holds the encrypted keystore; copy `keystore.age` only with a one-off container, not a home-directory bind mount.
- **Edit the policy** (the runtime image has no shell and no editor):
  ```sh
  docker run --rm -it --log-driver none --network none --cap-drop ALL --cap-add CHOWN --cap-add DAC_OVERRIDE --cap-add FOWNER \
    -v zenvoy402_zenvoy-data:/data busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 \
    sh -c 'vi /data/testnet/policy.toml && chown 10499:10499 /data/testnet/policy.toml && chmod 0600 /data/testnet/policy.toml'
  $C --profile operator run --rm operator policy-check
  ```
  Then accept it, with the daemon stopped (`$C stop zenvoyd`): read the summary `policy-check` printed and copy its `sha256` into `$C --profile operator run --rm operator policy-accept --sha256 <hex>`, which prints the summary again and asks for the passphrase. The daemon starts only under the policy last accepted ([ADR-0039](adr/0039-policy-changes-need-acceptance.md)); an unaccepted one makes `zenvoyd` exit with both digests in its error.
- **Run any other one-off container on the data volume** with `--log-driver none --network none` too (the keystore and the policy are the content). Do not bind-mount the data into a home directory.
- **Upgrading to a build with ADR-0025 (stricter domain keys):** a `policy.toml` domain key is now refused at load if the HTTP client's URL parser would not read it unchanged: a label starting with `xn--` that is not valid punycode, or a last label that is all digits or a `0x` number (the name is an address; a dotted quad such as `192.0.2.1` still loads, but the guard never pays an address host). Before restarting the daemon on the new image, run `policy-check` with the new binary (`$C --profile operator run --rm operator policy-check`); it names the offending key. A daemon that is restarted without this check refuses to start on such a key (fail closed).
- **Upgrading from the earlier image (uid 65532):** a volume that already holds files keeps their owner, and the daemon (now 10499) refuses to start. Fix the owner once, with the same restricted flags as the policy recipe, and no group bits:
  ```sh
  docker run --rm --log-driver none --network none --cap-drop ALL --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE \
    -v zenvoy402_zenvoy-data:/data -v zenvoy402_zenvoy-sock:/run/zenvoy busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 \
    sh -c 'chown -R 10499:10499 /data && chmod 0700 /data /data/testnet && chmod 0600 /data/testnet/* && chown 10499:10500 /run/zenvoy && chmod 2750 /run/zenvoy'
  ```
  Check afterwards that nothing in the data volume is in group 10500 or has group/world bits. Run `ledger verify` through the operator service.
- **Export the ledger for an audit (ADR-0037):** with the daemon stopped, `$C --profile operator run --rm operator ledger export --out /data/testnet/ledger-export-<date>.csv` writes every ledger decision and every wallet spend with its class to a new 0600 file in the data volume (it never overwrites; `--format json` and `--since <unix-ts>` are optional). Exit 2 means a wallet spend no guard decision accounts for. The file holds payment metadata (hosts, amounts, payees, txids): copy it out with the restricted one-off container below (`cat` instead of `rm`) and remove it from the volume when done. Sync first (start the daemon, let it sync, stop it): the export does not sync, and its header says `incomplete` otherwise.
- **Remove a ledger backup:** `ledger reset` (`$C --profile operator run --rm operator ledger reset --confirm-budget-reset`, daemon stopped) keeps the old ledger as `/data/testnet/ledger.jsonl.<unix-ts>.bak` and prints its name. zenvoyd never reads or deletes it (ADR-0021 amendment of 2026-11-20, #83); remove it once you no longer need its records, with the daemon running or not:
  ```sh
  docker run --rm --log-driver none --network none --cap-drop ALL --user 10499:10499 \
    -v zenvoy402_zenvoy-data:/data busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 \
    rm -- /data/testnet/ledger.jsonl.<unix-ts>.bak
  ```
  Never remove `ledger.jsonl` or `ledger.lock` (the live ledger and its lock). `rm` only unlinks the file; the data can remain on the disk and in volume snapshots; use disk encryption on the host.
- **Resume after a pause:** `$C stop zenvoyd`, `$C --profile operator run --rm operator resume`, `$C up -d zenvoyd`, unlock again.
- **Kill switch of a running daemon:** `docker kill --signal=SIGUSR1 zenvoy402-zenvoyd-1`.
- **Wipe everything:** `$C down -v` **deletes the keystore and the ledger**. Back up first.

## What CI checks

`deploy/docker/lint.sh` (static) and `deploy/docker/smoke-test.sh` (runtime); the list is in ADR-0020. They are container hardening checks. There is no Docker attack demo equivalent to ADR-0012 yet, so they do not prove the thesis in this format.
