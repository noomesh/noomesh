# Install

From an empty Linux box to a running controller; done when `noo cluster verify --wait` exits 0.

## For people

```bash
# The installer script is attached to every noo-cli release; "latest" always
# resolves to one (stack releases are never marked Latest), so no tag is needed:
curl -fsSL https://github.com/noomesh/noomesh/releases/latest/download/install.sh -o install.sh && sh install.sh

# From a checkout (never pipes into sh; runs the repo-local script):
scripts/install-noo.sh
```

```bash
noo onboard            # plain terminal; or --tui, or --web (http://127.0.0.1:7080)
noo onboard --ci       # non-interactive: accept defaults, LAN-only unless Tailscale is already up; the admin password is generated and never shown — set your own with `noo security admin-password reset`
```

The wizard leaves the stack running. Check it with `noo health`, then
`noo cluster verify`: no FAIL means ready; `!` rows are notes.

You need Linux x86_64 (or WSL2), about 25 GB of free disk, 16 GB of RAM, and
Docker Engine 28 or newer with the Compose v2 plugin, 2.33.0 or newer (the
oldest noomesh supports; on Ubuntu/Debian the wizard offers to install it). The details of each step are in the agent part below.

**Next:**

- [first-chat.md](first-chat.md) — talk to what you built, ingest a document, find the dashboard
- [add-ons.md](add-ons.md) — switch on knowledge, voice, the licensed tiers
- [standalone-controller.md](standalone-controller.md) — a controller from the binary alone
- [multi-instance.md](multi-instance.md) — several stacks on one host
- [../cli/README.md](../cli/README.md) — how the `noo` CLI is organised

## For agents

**What a person provides first:** Docker Engine 28 or newer with the Compose v2 plugin, 2.33.0 or newer (`noo onboard --ci` will not install it and stops at the prerequisites step), passwordless sudo (or a person runs each `sudo` line the wizard prints), and outbound HTTPS (the hosts in the minimums table below).

**Steps, with their exit codes:**

1. The installer (the first block above): exit 0, and `noo` is at `~/.local/bin/noo`.
2. `noo onboard --ci --root-ok`: exit 0. `--root-ok` runs the root steps through `sudo -n`, so it needs passwordless sudo. The admin password is generated and never shown.
3. `noo --json cluster verify --wait`: exit 0 means done; exit 1 means run each failing row's `remedy`.

**Left for a person:** storing the two backup passphrases off this machine; learning the admin password (`noo security admin-password reset --stdout --yes`); joining a tailnet (a browser login). Onboard turns on linger for the user it runs as (`loginctl enable-linger`, through the same sudo), so noo-hostd starts at boot with no login; `noo cluster verify`'s `hostd at boot` row WARNs when it is off and prints the `sudo loginctl enable-linger <user>` line.

### Requirements and platform

noomesh is a self-hosted AI agent cluster that runs on your own hardware.
This page takes an empty Linux box to a running controller: install the
`noo` binary, pick an install shape, run the setup wizard, check health.
This is the primary path; [standalone-controller.md](standalone-controller.md)
is the no-checkout variant of the same step, and
`noo --help` lists every command.

Requirements: Linux (or WSL2), Docker Engine 28 or newer, Docker Compose v2, 2.33.0 or newer (the oldest noomesh supports; on Ubuntu/Debian
the wizard offers to install it: get.docker.com, uses sudo)
(`docker compose version` must work — Ubuntu's `docker.io` ships without
it, add `docker-compose-v2` from Ubuntu, or `docker-compose-plugin` from Docker's
own apt repository, which is newer and preferred), `openssl` (a CA rotation and an add-on's start verify certificates with it), and optionally an NVIDIA GPU. The services run from Docker
images; nothing Python is needed on the host for the launcher itself (the installer's signature check needs `python3`, OpenSSL 3, or an already-installed `noo`) — the
`noo` binary you just installed reads `noomesh.yaml` for it (compose_env,
the add-on map, and the watched-folder/workspace mounts regenerated on
every start). A host `python3` with PyYAML is only used as a fallback in a
contributor checkout running the scripts directly without `noo` on PATH, and
only for compose_env and the add-on map: the folder mounts are written by `noo`
alone. For what it cannot read, the launcher prints one line naming what it skipped and keeps
the previous mounts (harmless on a fresh install, stale after you add
folders). `git` only for a contributor checkout.

Compose runs only on the controller (workers use the node agent's Docker
API). Its minimum is `MIN_COMPOSE` in `noo-cli/src/commands/cluster_verify.rs`,
2.33.0, the Compose that Docker Engine 28 bundles; CI's `start-inputs` job
runs the launcher on it, and on 2.24.6 (Ubuntu 24.04's release-pocket
`docker-compose-v2`) as a canary below it. Changing it is the operator's
decision. `noo onboard` warns below it and goes on, and `noo cluster verify
--controller` has a `docker compose` row: below 2.33.0 WARN (the remedy names
the `apt-get` command for this machine's package, or Docker Desktop; noomesh
does not install it), `cannot be checked` WARN when the
version does not read, FAIL with the package to install when there is no
Compose v2, ok otherwise. An existing install below either minimum (Engine
28, Compose 2.33.0) is never refused by an upgrade, a start or a roll: verify
WARNs, with the command to run.

**On WSL2, keep the VM from idling out.** WSL2 shuts its virtual machine
down after a period with no open Windows terminal into it, and that stops
the controller with it: every container goes down, and nodes lose their
controller until someone opens a terminal again. On
Windows 11, turn the idle shutdown off in `%UserProfile%\.wslconfig` on the
Windows side:

```ini
[wsl2]
vmIdleTimeout=-1
```

Then run `wsl --shutdown` from PowerShell once, so WSL2 starts again with
the setting. `-1` means never; the value is otherwise milliseconds. Windows
10's WSL2 ignores this setting: there, keep one WSL terminal open on the
controller.

The controller runs on Linux x86_64 (amd64) today: its images are published
for amd64 only, and `noo onboard` says so before it starts on an arm64 box or
a Mac. Those join an amd64 controller as nodes (see
[supported-hardware.md](./supported-hardware.md)).

Minimums, for one box running the controller and its first model (the
numbers are approximate and grow with the models you pull):

| | Minimum | Why |
|---|---|---|
| Disk | 25 GB free where Docker keeps its images | the stack's images (~6.5 GB unique, measured), the default model (`gemma4:e2b`, a 4.6 GB download), and headroom for an upgrade; a fresh Ubuntu 24.04 that also installed Docker grew by ~15 GB. `noo onboard` checks this before it starts and stops below it; `noo onboard --min-free-gb <n>` sets another floor if you know this box needs less |
| RAM | 16 GB | the stack idles at ~6 GB; a CPU-only box also holds the model in RAM |
| GPU | optional; 4 GB+ VRAM to run a model on it | under ~10 GB the wizard offers a model verified to fit; with none, Ollama runs on CPU (slow) and the wizard offers a model that fits the free memory, or says none does |
| Network | outbound HTTPS to `ghcr.io`, `ollama.com` and `github.com` at install (every stack image comes from `ghcr.io`); when the wizard installs Docker, also `get.docker.com`, `download.docker.com` and your distro's package mirror; `registry-1.docker.io` only if you pick the vLLM backend | pulling images and the first model, plus releases, the stack lock and its signature, and the hostd asset from GitHub; nothing inbound |

### 1. Install the `noo` binary

`noo` is a single static binary published on every `noo-cli-v*` GitHub
release, for `x86_64` and `aarch64` Linux (musl) and Apple-silicon macOS.
The installer resolves the newest final release (release candidates only with `NOO_CLI_PRERELEASE=1`), downloads the asset for your
platform plus the release's signed `sha256sums.txt`, checks that manifest's
signature against a release key pinned in the script, refuses to install on
a signature or checksum mismatch, and puts the binary in `~/.local/bin/noo`.

The commands are in [For people](#for-people) above.

The installer fetches the binary and its signed checksums, and tells you when it cannot resolve a release. Knobs the installer reads:

| Variable | Effect |
|---|---|
| `NOO_CLI_VERSION` | pin a release (`0.2.16`, `v0.2.16` and `noo-cli-v0.2.16` all work) instead of the newest |
| `NOO_INSTALL_DIR` | install somewhere other than `~/.local/bin` |
| `NOO_CLI_REPO` | fetch from a different `owner/repo` |

Then:

```bash
noo --version
noo whoami        # "client-only" on a fresh host — expected
```

`noo whoami` reports what the box is: `controller`, `node`, `both`, or
`client-only`. On a node-only box it also lists which verbs run there.

Updating later is `noo upgrade` (binary only), `noo upgrade --stack` (also
move the Docker stack to the images paired with that release), or
`noo upgrade --all` (plus the fleet's nodes). `noo upgrade --check` only
reports.

### 2. Where it lives

The default, and the only shape a machine without this source tree can
take, is **standalone**: `noo onboard` run outside any checkout writes the
compose files, scripts and templates embedded in the binary to `~/.noo`,
pulls the released images (`stack-v*` tags) and persists dist mode. Nothing
to clone, nothing to keep in sync. Details, including the `--bundle` variant
and updating: [standalone-controller.md](standalone-controller.md).

Standalone auto-detects: a bare `noo onboard` run outside any checkout (and
with `NOO_REPO_ROOT` unset) prints *no repo checkout found — onboarding in
STANDALONE mode* and continues. `--standalone` is the explicit override.

The core images are public at `ghcr.io/noomesh`, so a standard install needs
**no registry login**. Licensed add-ons (`trellion-intel`, `evolve`) are
separate private packages: GHCR access is granted with the entitlement, and
only then do you need `docker login ghcr.io` (a personal access token with
`read:packages`; a `gh auth` OAuth token is refused with `denied`).

#### Contributors: run from a checkout

Standing inside a git checkout keeps the repo-based install. It differs only
in where the compose files come from and whether images are built or
pulled; the wizard, the CLI and the running stack are the same.

| Shape | You need | Images |
|---|---|---|
| **dist** | a git checkout | pulled from the release registry (`stack-v*` tags) |
| **dev** | a git checkout and `docker login dhi.io` (hardened base images) | built from this source tree — for changing the code |

The install matrix runs the release path above on fresh machines; this
from-source path is **not** covered by it (nothing installs from a fresh
clone in CI), so treat it as the developer's path.

A separate **reboot cell** (dispatch only, `cells=reboot`) installs the release in a KVM guest, reboots it and judges that the stack comes back with no command (noo-hostd's boot restore); it reports `REBOOT <check> PASS|FAIL|SKIP` lines, and a skipped cell means the runner had no `/dev/kvm`.

```bash
git clone https://github.com/noomesh/noomesh.git ~/noomesh
cd ~/noomesh
```

The shape is persisted as the `NOO_INSTALL_MODE` bootstrap flag in `.env`
(`dev` or `dist`). The wizard asks once in the Services step — the default
is `dist`; answer `dev` to build — and every later `noo stack start`
honours the persisted answer. `noo stack start --dev` forces a one-off build
from source; `--dist [--tag <stack-vX.Y.Z>]` forces the released images.
Passing both is an error. A dev build that fails stops the wizard there;
nothing is started from a missing image.

In dist mode the image tag comes from `--tag`, else `NOO_IMAGE_TAG` (env,
then `.env`), else the newest local `stack-v*` git tag. No registry
login is needed for the core images; the launcher notes it when none is present
and pulls anonymously (a licensed add-on image that is denied is reported by
compose). A repo install runs `noo stack`
verbs from inside the checkout (or with `NOO_REPO_ROOT` pointing at it).

### 3. Run the setup wizard

The command is in [For people](#for-people) above.


The wizard runs eleven steps — prerequisites, environment, secrets and
admin account, Tailscale, PKI and cluster enrollment, storage, services,
first model, channels, add-ons, summary — and prints `step N/11` as it goes.
Run `noo onboard --help` for every flag; the
add-ons it offers (knowledge, voice, licensed tiers) are in
[add-ons.md](add-ons.md).

### What the wizard asks you

On a fresh box the wizard asks about 36 questions; Enter is right for all but the ones below. It uses sudo for Docker, the cluster certificate, the host agent and three boot-time services.

Enter accepts the default at every prompt. These are the ones to read:

| The prompt | What to type |
|---|---|
| `Install the missing prerequisites now? (uses sudo)` | Enter (yes): installs Docker (get.docker.com) and the listed packages; asks your sudo password. It then holds the Docker packages it installed (with apt-mark), so an unattended upgrade cannot restart every container; a Docker you already had is not held. To take a Docker update: [Host updates](../operating/runbooks/host-updates.md#taking-a-docker-security-update). |
| `Admin password`, then `Confirm password` | a password of your choice, twice: at least 12 characters, not a common one, not containing the username. Enter alone is refused. |
| `Stored both in a password manager OFF this machine` | `y`, once you have copied the two backup passphrases it just printed somewhere off this machine. Without them an encrypted backup cannot be restored, so the default (N) asks again. |
| `Tailscale is not installed. Install it now` | `n` on a single machine with no tailnet: the dashboard is then on `https://localhost:8080`. `y` puts this machine on your tailnet (it may ask for sudo, then shows a login link). There is no default: Enter asks again. |
| `Join your tailnet now?` | `n` on a single machine with no tailnet; `y` to join (it opens a login link). There is no default: Enter asks again. |
| `Install dashboards, log search and request traces` | Enter (No) keeps Grafana, Loki and Tempo off; Prometheus and alerts run anyway. y adds them (about 250 MiB idle); later: noo stack monitoring on. |

When it finishes and services were started, the summary prints the
endpoints: the dashboard on `localhost:8080` (and on your tailnet name if
Tailscale was configured) and Grafana, when you said yes to it. Without Tailscale the
dashboard is served with a certificate from the cluster's own CA, so a browser
warns until you trust it: see [trust-the-cluster-ca.md](trust-the-cluster-ca.md).
Open Grafana from the console's **Open Grafana** button: your noomesh account
signs you in, and Grafana has no password of its own to type. On a tailnet
controller Grafana answers on your tailnet name, port 3000, with the same
trusted certificate as the console (`tailscale serve` fronts it); the button
takes you there. On a `local`, `all` or LAN-bound controller Grafana is on the
controller's loopback only: from another machine, run
`ssh -L 3000:127.0.0.1:3000 <you>@<controller>` first (see
[monitoring.md](../operating/monitoring.md)).

Before `noo onboard` has issued certificates, the CLI's default gateway URL
is `http://localhost:8080`. That is the **only** cleartext the CLI will
speak: `http://` to a loopback address, for local development. Point it at
a non-loopback `http://` URL and it refuses (exit 3, `tls_untrusted`)
rather than putting your credential on the wire.
Once onboarding writes `NOO_TLS_CERT` the default becomes `https://`.

### 4. Start, stop, and inspect the stack

Service control on **this host** goes through `noo stack` (the fleet of
nodes is `noo cluster` — see the [CLI overview](../cli/README.md) for the
naming rule).

```bash
noo stack start                 # honours NOO_INSTALL_MODE; controller profile, GPU tier auto-detected
noo stack start --profile vllm  # add a compose profile
noo stack status
noo stack logs gateway --follow
noo stack restart --force       # recreate containers so new env and secrets are read
noo stack stop
noo stack rebuild               # dev mode: rebuild images and restart
```

`noo stack start` wraps `scripts/noomesh-start.sh`, which layers the
compose files (`docker-compose.cluster.yml`, the GPU embed overlay when
`nvidia-smi` succeeds, an auto-generated `docker-compose.override.yml`,
the dist overlay last), picks the `controller` profile unless the install
persisted another default, appends `gpu-tier1`/`gpu-tier2` from the
detected VRAM, and adds each enabled add-on's compose overlay file
(`docker-compose.<addon>.yml`, from the `addons:` map in `noomesh.yaml` —
add-ons are overlays, not compose profiles). Drive `docker compose` by hand
only when you know why. More on day-to-day operation:
[../operating/operator-manual.md](../operating/operator-manual.md).

### 5. The triage trio

Three commands answer "what is this box, is it up, and is Docker sane":

```bash
noo whoami           # controller / node / both / client-only
noo health           # GET /health; per-dependency table; exit 0 healthy, 5 degraded, 3 unreachable
noo doctor docker    # read-only: detects unclean-shutdown damage and prints the recovery recipe
```

`noo health` prints each dependency as ok / down / not reported and, when
something is down, the exact `noo stack logs <dep>` to run next. `--json`
prints the gateway's raw body, which includes an `addons` object
(`trellion`, `evolve`, `identity`, `trellion_intel` → `enabled` / `disabled` /
`unlicensed`). `voice` is launcher-only and does not appear here.

`noo doctor docker` counts ghost container records, empty names and
`Exited (255)` containers — the signature of a host that rebooted under
Docker. It never repairs by itself: a damaged host gets a four-step
runbook (remove what Docker can remove, stop Docker and clear
`/var/lib/docker/containers`, prune the builder, `noo stack start`). Exit
code is 1 when damaged, 0 when clean. An `inspect` that does not answer in
10 s is counted on its own line (`inspect timed out`), never as a ghost:
the daemon, or a container's bind mount, is hung. When docker itself does
not answer, it says which of four things it saw: permission denied (join the
docker group), not answering (`sudo systemctl start docker`), a timeout
(`sudo systemctl status docker`), or docker missing; `noo doctor exposure`
says the same.

The exit-code contract every `noo` command follows is in the
[CLI overview](../cli/README.md#contracts).

### Words you will see

| Word | Means |
|---|---|
| controller | the machine that runs the gateway, the database and the console; the rest of the cluster answers to it |
| node | a machine that runs work for the controller (models, the harness); the controller is usually a node too |
| self node | the controller's own node |
| tier | how much a node can run, from its hardware (`noo cluster status` shows it) |
| placement | a declaration that a node should run a backend and a model (`noo cluster place`) |
| harness | the program on a node that runs a coding agent's loop (Claude Code, Codex, …) |
| seat | a display (kiosk) enrolled to show the console; never a node |
| embedder | the model that turns your documents into vectors so `noo rag` and chat can search them; noomesh ships one (harrier), set up by the wizard |
| door | a node's TLS front for a backend: the controller reaches a node's model server only through it |
| posture | the security settings the wizard sets (for example, whether an agent's commands need approval); `noo security posture list` shows them |
