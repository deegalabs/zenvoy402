# Running zenvoyd with Docker Compose

Decisions: [ADR-0016](adr/0016-docker-deployment.md), [ADR-0020](adr/0020-compose-hardening.md). Testnet.

## The one condition

Control of the Docker daemon is root on the host. The isolation between agent and daemon holds only if the agent's OS user **cannot reach Docker**. There is no isolation if the agent runs as a user that is in the `docker` group, owns a rootless Docker daemon, is the Docker Desktop user, or can use `/var/run/docker.sock`. Never mount that socket into an agent container. Docker Desktop on macOS and Windows therefore gives no agent isolation when the agent runs as the logged-in user.

Supported agent shapes:

1. **Agent in a container.** It mounts only the `zenvoy-sock` volume, is in group 10500 (`group_add: [10500]` or `user: "<uid>:10500"`) and has no Docker socket. Use the hardening anchor from `compose.yaml` and `network_mode: none`.
2. **Agent on the host as a dedicated OS user without Docker access.** Use `compose.host-agent.yaml`; setup commands are in that file. Only the socket directory is shared. Check that the user is not in the `docker` group (`id`), and keep the data in the named volume.

`docker compose run agent status` in `compose.yaml` is a check run by the operator, not how an agent calls zenvoyd.

## First start

```sh
C="docker compose -f deploy/docker/compose.yaml"
$C build
$C --profile operator run --rm operator init        # passphrase twice; never logged (log driver none)
$C up -d zenvoyd
docker attach --detach-keys="ctrl-q,ctrl-q" zenvoy402-zenvoyd-1   # type the passphrase ONCE, then ctrl-q ctrl-q
$C --profile agent run --rm agent status            # '"ok": true' when unlocked
```

The prompt was printed before you attached, so the screen may be empty. If the daemon is already unlocked, typing the passphrase echoes it into the container log; run `$C --profile agent run --rm agent status` first and attach only if it does not answer. Do not press Ctrl-C in the attached session (it stops the daemon).

## Recipes (all through the operator service or a one-off container)

Stop the daemon first for anything that touches the ledger: `$C stop zenvoyd`.

- **Backup of the seed:** `$C --profile operator run --rm operator backup`. The terminal shows the 24 words; the operator service is never logged. Do this on a machine you trust, away from screen recording, and away from log collectors that read terminal sessions. Never run `backup` through the `zenvoyd` service. The data volume holds the encrypted keystore; copy `keystore.age` only with a one-off container, not a home-directory bind mount.
- **Edit the policy** (the runtime image has no shell and no editor):
  ```sh
  docker run --rm -it -v zenvoy402_zenvoy-data:/data busybox@sha256:73aaf090f3d85aa34ee199857f03fa3a95c8ede2ffd4cc2cdb5b94e566b11662 \
    sh -c 'vi /data/testnet/policy.toml && chown 10499:10499 /data/testnet/policy.toml && chmod 0600 /data/testnet/policy.toml'
  $C --profile operator run --rm operator policy-check
  ```
- **Resume after a pause:** `$C stop zenvoyd`, `$C --profile operator run --rm operator resume`, `$C up -d zenvoyd`, unlock again.
- **Kill switch of a running daemon:** `docker kill --signal=SIGUSR1 zenvoy402-zenvoyd-1`.
- **Wipe everything:** `$C down -v` **deletes the keystore and the ledger**. Back up first.

## What CI checks

`deploy/docker/lint.sh` (static) and `deploy/docker/smoke-test.sh` (runtime); the list is in ADR-0020. They are container hardening checks. There is no Docker attack demo equivalent to ADR-0012 yet, so they do not prove the thesis in this format.
