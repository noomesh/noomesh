# Troubleshooting the first run

The failures below are the ones a fresh install runs into. Start with the
triage trio, which answers "what is this box, is it up, and is Docker sane":

```bash
noo whoami           # controller / node / both / client-only
noo health           # per-dependency table; exit 0 healthy, 5 degraded, 3 unreachable
noo doctor docker    # read-only; exit 1 when Docker is damaged, with the recovery steps
```

When `noo health` shows something down it prints the `noo stack logs <dep>`
command to run next.

## For people

### Docker

| Symptom | Fix |
|---|---|
| `docker compose version` fails, or the wizard's prerequisites step stops on Compose | The Compose v2 plugin is required. Ubuntu's `docker.io` ships without it: add `docker-compose-v2` from Ubuntu, or `docker-compose-plugin` from Docker's own apt repository (newer, preferred). |
| Every container is `Exited (255)` after a reboot, usually on WSL2 | `noo doctor docker`, follow the recovery recipe it prints, then `noo stack start`. It never repairs on its own. |
| After a reboot the stack stays down until you log in to the controller | noo-hostd (a user unit) starts only at login without linger. `noo cluster verify` shows the `hostd at boot` row; run the `sudo loginctl enable-linger <user>` it prints. |
| On WSL2 the controller stops by itself after a while with no terminal open (everything down, nodes lose the controller) | WSL2 idled its VM out. Set `vmIdleTimeout=-1` under `[wsl2]` in `%UserProfile%\.wslconfig` (Windows 11), run `wsl --shutdown` once, then `noo stack start`. See [install.md](install.md). |

### Ports

| Symptom | Fix |
|---|---|
| `noo stack start` refuses because a port is in use | `ss -ltnp \| grep 8080` finds what holds it. It is usually another noomesh instance or a stray container: `noo stack status`. To run a second stack on purpose, see [multi-instance.md](multi-instance.md). |
| Dashboard unreachable | It is `https://localhost:8080`. Grafana runs only if you said yes to dashboards in the wizard (`noo stack monitoring on` adds it later); then it is at `https://localhost:3000`. The browser wizard (`noo onboard --web`) listens on `http://127.0.0.1:7080` only while it runs. |

### The browser warns about the certificate

The dashboard is served with a certificate from your install's own CA, so a
browser warns until it trusts that CA. This is expected and is not a fault.
Either open the `ts.net` URL (it carries a public certificate and needs
nothing installed) or trust the CA:
[trust-the-cluster-ca.md](trust-the-cluster-ca.md).

The `noo` CLI itself refuses a non-loopback `http://` gateway URL (exit 3,
`tls_untrusted`) rather than send your credential in the clear.

### The stack starts but chat does not work

- **The model is still loading.** After the first start the backend can take
  minutes to load, longer on CPU. Chat says the backend is not ready. Wait,
  then retry; `noo stack logs <dep>` shows progress.
- **"No backend available".** Nothing is placed, or a backend is cooling down:
  `noo cluster status`.
- **Knowledge commands answer 503.** The knowledge add-on is off
  (`addons.trellion: false` in `noomesh.yaml`) or its container crashed:
  `noo health --json` shows the add-on state, `docker logs noo-trellion` the
  crash. See [add-ons.md](add-ons.md).
- **An environment change had no effect.** A plain restart keeps the old
  environment: `noo stack restart --force <service>`.

### Start-up refusals

`noo stack start` checks before it launches and tells you the fix:

| Message | Fix |
|---|---|
| a required secret is empty | `noo security secrets audit`, then `noo onboard --only secrets` |
| bind-mount sources are missing or the wrong type | run each `fix:` line it prints; for a directory sitting where a file belongs, `sudo rmdir` it first |
| the gateway restarts in a loop | `docker logs noo-gateway --tail 200`: a drifted database password (`noo security secrets resync --all`), a missing certificate (`noo security pki status`) or a failed migration (`noo db status`). `noo upgrade` prints the gateway's last error line when its wait for the gateway runs out |

### Locked out

Reset the admin password on the controller:

```bash
noo security admin-password reset
```

`noo onboard --ci` generates the admin password and never shows it, so this
is the normal route after a non-interactive install.

More: [operator-manual.md](../operating/operator-manual.md) has the
day-to-day troubleshooting table, and `noo --help` lists every command.

## For agents

Triage in this order and read before you change anything:

1. `noo whoami`: the `noo stack` verbs act on this host only, so they need
   `controller` or `both`.
2. `noo --json health`: exit 0 is healthy, 5 degraded (the body names the
   dependency), 3 the gateway did not answer.
3. `noo doctor docker`: read-only; exit 1 means Docker is damaged, or
   could not be asked (the daemon is down or this user cannot reach it);
   the message says which.

Then, by what you found:

- **A dependency is down:** `noo stack logs <dep> --tail 200` first. An
  environment or secret change that had no effect needs
  `noo stack restart --force <service>`, which recreates it and reloads
  its environment and secrets. A plain restart keeps the old environment
  (it recreates only a service whose pinned image moved).
- **A model is still loading:** chat says its backend is not ready. It
  clears by itself: wait for `noo health` to exit 0, restart nothing.
- **"No backend available":** `noo --json cluster status` shows what is
  placed and running.
- **A start-up refusal:** run the read-only check it names first
  (`noo security secrets audit`, `noo security pki status`, `noo db status`)
  and report what it says. Changing secrets or database passwords
  (`noo security secrets resync --all`, `noo onboard --only secrets`) is the
  person's call.

Leave to a person: the recovery recipe `noo doctor docker` prints (it
removes containers and clears Docker's state), anything on the Windows side
of WSL2, trusting the cluster CA in a browser, and resetting the admin
password (`noo security admin-password reset` shows the new one once; never
capture it in a log). Never point `noo` at a non-loopback `http://` URL: it
refuses with exit 3 (`tls_untrusted`), and that refusal is correct.
